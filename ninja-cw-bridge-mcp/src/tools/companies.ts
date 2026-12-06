import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { ninja, ninjaConfigured, ninjaBaseUrl } from "../ninja.js";
import { cw, cwConfigured } from "../cw.js";
import { matchCompanies } from "../match.js";
import { loadMappings, saveMappings, upsertLinks, dataDir, type CompanyLink } from "../settings.js";
import { describeError } from "../http.js";
import { ok, fail, safe } from "./common.js";

export function registerCompanyTools(server: McpServer): void {
  server.registerTool(
    "bridge_status",
    {
      title: "Bridge Connection Check",
      description:
        "Check that both NinjaOne and ConnectWise credentials work, and show how many Ninja organizations are linked to ConnectWise companies. Run this first when setting up or when something fails.",
      inputSchema: z.object({}),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async () => {
      const lines = ["# NinjaOne ↔ ConnectWise bridge status", ""];
      let orgCount: number | undefined;
      if (!ninjaConfigured()) lines.push("- **NinjaOne**: ❌ not configured (NINJAONE_CLIENT_ID / NINJAONE_CLIENT_SECRET)");
      else {
        try {
          orgCount = (await ninja.organizations()).length;
          lines.push(`- **NinjaOne**: ✅ ${ninjaBaseUrl()} — ${orgCount} organizations`);
        } catch (e) {
          lines.push(`- **NinjaOne**: ❌ ${describeError(e)}`);
        }
      }
      if (!cwConfigured()) lines.push("- **ConnectWise**: ❌ not configured (CW_SITE, CW_COMPANY_ID, CW_PUBLIC_KEY, CW_PRIVATE_KEY, CW_CLIENT_ID)");
      else {
        try {
          const info = await cw.get<{ version?: string; cloudRegion?: string }>("system/info");
          lines.push(`- **ConnectWise**: ✅ ${info.version ?? "connected"}${info.cloudRegion ? ` (${info.cloudRegion})` : ""}`);
        } catch (e) {
          lines.push(`- **ConnectWise**: ❌ ${describeError(e)}`);
        }
      }
      const links = await loadMappings();
      lines.push(
        `- **Company links**: ${links.length}${orgCount !== undefined ? ` of ${orgCount} orgs` : ""} saved in ${dataDir()}`,
      );
      if (!links.length) lines.push("", "No links saved yet — run bridge_map_companies.");
      return ok(lines.join("\n"));
    }),
  );

  server.registerTool(
    "bridge_map_companies",
    {
      title: "Match Ninja Orgs To ConnectWise Companies",
      description: `Compare every NinjaOne organization with ConnectWise companies and propose links.

Match levels: exact name → normalized (ignores Inc/LLC/punctuation/"&") → fuzzy (word overlap, needs review) → none.
Organizations already linked are shown as such. Nothing is saved unless save is set:
  - save="none" (default): report only
  - save="confident": save exact + normalized matches (safe)
  - save="all": also save fuzzy matches — only after the user has reviewed them
Saved links are used by every other bridge tool. Fix a wrong or missing one with bridge_link_company.`,
      inputSchema: z.object({
        save: z.enum(["none", "confident", "all"]).default("none").describe("Which proposed links to save"),
        show: z.enum(["all", "unlinked"]).default("all").describe("'unlinked' hides orgs that already have a saved link"),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async ({ save, show }) => {
      const [orgs, companies, links] = await Promise.all([ninja.organizations(), cw.activeCompanies(), loadMappings()]);
      const matches = matchCompanies(orgs, companies);
      const linked = new Map(links.map((l) => [l.ninjaOrgId, l]));

      const toSave: CompanyLink[] = [];
      const now = new Date().toISOString();
      const rows: string[] = [];
      const counts = { linked: 0, exact: 0, normalized: 0, fuzzy: 0, none: 0 };

      for (const m of matches) {
        const l = linked.get(m.org.id);
        if (l) {
          counts.linked++;
          if (show === "all") rows.push(`- 🔗 **${m.org.name}** (#${m.org.id}) → ${l.cwCompanyName} [${l.cwCompanyIdentifier}] — saved (${l.source})`);
          continue;
        }
        counts[m.kind]++;
        if (m.company) {
          const icon = m.kind === "fuzzy" ? "🟡" : "🟢";
          rows.push(
            `- ${icon} **${m.org.name}** (#${m.org.id}) → ${m.company.name} [${m.company.identifier}] (CW #${m.company.id}) — ${m.kind}${m.kind === "fuzzy" ? ` ${(m.score * 100).toFixed(0)}%` : ""}` +
              (m.alternatives.length ? `; also: ${m.alternatives.map((a) => a.name).join(", ")}` : ""),
          );
          if (save === "all" || (save === "confident" && m.kind !== "fuzzy")) {
            toSave.push({
              ninjaOrgId: m.org.id,
              ninjaOrgName: m.org.name,
              cwCompanyId: m.company.id,
              cwCompanyIdentifier: m.company.identifier,
              cwCompanyName: m.company.name,
              source: "auto",
              linkedAt: now,
            });
          }
        } else {
          rows.push(
            `- 🔴 **${m.org.name}** (#${m.org.id}) → no match` +
              (m.alternatives.length ? `; candidates: ${m.alternatives.map((a) => `${a.name} [${a.identifier}]`).join(", ")}` : ""),
          );
        }
      }

      let savedNote = "";
      if (toSave.length) {
        const file = await saveMappings(upsertLinks(links, toSave));
        savedNote = `\n\n✅ Saved ${toSave.length} new link(s) to ${file}.`;
      } else if (save !== "none") {
        savedNote = "\n\nNothing new to save.";
      }

      const header = [
        `# Ninja org → ConnectWise company matches`,
        `${orgs.length} Ninja orgs · ${companies.length} active CW companies`,
        `🔗 saved ${counts.linked} · 🟢 exact ${counts.exact} · 🟢 normalized ${counts.normalized} · 🟡 fuzzy ${counts.fuzzy} · 🔴 none ${counts.none}`,
        "",
      ];
      const next =
        save === "none" && counts.exact + counts.normalized + counts.fuzzy > 0
          ? "\n\nNext: re-run with save=\"confident\" to keep the 🟢 matches, review 🟡 ones, and link 🔴 orgs with bridge_link_company."
          : "";
      return ok(header.concat(rows).join("\n") + savedNote + next, {
        counts,
        saved: toSave.length,
        matches: matches.map((m) => ({
          ninjaOrgId: m.org.id,
          ninjaOrgName: m.org.name,
          saved: linked.has(m.org.id),
          kind: m.kind,
          cwCompanyId: m.company?.id,
          cwCompanyName: m.company?.name,
        })),
      });
    }),
  );

  server.registerTool(
    "bridge_link_company",
    {
      title: "Link Or Unlink A Ninja Org And CW Company",
      description:
        "Save (or remove) the link between one NinjaOne organization and one ConnectWise company. Use for orgs that bridge_map_companies couldn't match, or to correct a wrong match. Give the CW company by id or identifier.",
      inputSchema: z.object({
        ninja_org_id: z.number().int().describe("NinjaOne organization ID"),
        cw_company_id: z.number().int().optional().describe("ConnectWise company ID"),
        cw_company_identifier: z.string().optional().describe('ConnectWise company identifier, e.g. "ACME"'),
        remove: z.boolean().default(false).describe("Remove the saved link for this org instead of creating one"),
      }),
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    safe(async ({ ninja_org_id, cw_company_id, cw_company_identifier, remove }) => {
      const links = await loadMappings();
      if (remove) {
        const kept = links.filter((l) => l.ninjaOrgId !== ninja_org_id);
        if (kept.length === links.length) return ok(`No saved link for Ninja org #${ninja_org_id}.`);
        await saveMappings(kept);
        return ok(`Removed the link for Ninja org #${ninja_org_id}.`);
      }
      if (!cw_company_id && !cw_company_identifier) return fail("Give cw_company_id or cw_company_identifier.");

      const org = await ninja.organization(ninja_org_id);
      let company: { id: number; identifier: string; name: string } | undefined;
      if (cw_company_id) company = await cw.get(`company/companies/${cw_company_id}`, { fields: "id,identifier,name" });
      else {
        const hits = await cw.listAll<{ id: number; identifier: string; name: string }>(
          "company/companies",
          { conditions: `identifier="${cw_company_identifier!.replace(/"/g, '\\"')}"`, fields: "id,identifier,name" },
          2,
        );
        company = hits[0];
      }
      if (!company) return fail(`No ConnectWise company with identifier "${cw_company_identifier}".`);

      const replaced = links.filter((l) => l.ninjaOrgId === org.id || l.cwCompanyId === company!.id);
      const link: CompanyLink = {
        ninjaOrgId: org.id,
        ninjaOrgName: org.name,
        cwCompanyId: company.id,
        cwCompanyIdentifier: company.identifier,
        cwCompanyName: company.name,
        source: "manual",
        linkedAt: new Date().toISOString(),
      };
      const file = await saveMappings(upsertLinks(links, [link]));
      const note = replaced.length
        ? `\nReplaced: ${replaced.map((r) => `${r.ninjaOrgName} → ${r.cwCompanyName}`).join("; ")}`
        : "";
      return ok(`Linked **${org.name}** (Ninja #${org.id}) → **${company.name}** [${company.identifier}] (CW #${company.id}).${note}\nSaved in ${file}.`);
    }),
  );

  server.registerTool(
    "bridge_list_links",
    {
      title: "List Saved Company Links",
      description: "Show every saved NinjaOne organization ↔ ConnectWise company link (no API calls).",
      inputSchema: z.object({}),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    safe(async () => {
      const links = await loadMappings();
      if (!links.length) return ok("No company links saved yet. Run bridge_map_companies.");
      const lines = [`# Saved company links (${links.length})`, ""];
      for (const l of links) {
        lines.push(`- **${l.ninjaOrgName}** (Ninja #${l.ninjaOrgId}) → ${l.cwCompanyName} [${l.cwCompanyIdentifier}] (CW #${l.cwCompanyId}) — ${l.source}, ${l.linkedAt.slice(0, 10)}`);
      }
      return ok(lines.join("\n"), { links });
    }),
  );
}
