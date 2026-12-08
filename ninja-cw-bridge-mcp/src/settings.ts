/**
 * Bridge settings + the persisted Ninja org ↔ CW company map.
 *
 *   BRIDGE_DATA_DIR            where mapping.json lives (default ~/.ninja-cw-bridge)
 *   BRIDGE_TICKET_BOARD        default CW board for alert tickets (e.g. "Help Desk")
 *   BRIDGE_TICKET_PREFIX       summary prefix for alert tickets (default "[NinjaOne]")
 *   BRIDGE_CONFIG_STATUS       CW configuration status for new configs (default: CW's default status)
 *   BRIDGE_CONFIG_TYPE_MAP     JSON mapping Ninja nodeClass → CW configuration type name; merged over defaults
 */
import { promises as fs } from "node:fs";
import path from "node:path";
import os from "node:os";

export interface CompanyLink {
  ninjaOrgId: number;
  ninjaOrgName: string;
  cwCompanyId: number;
  cwCompanyIdentifier: string;
  cwCompanyName: string;
  source: "auto" | "manual";
  linkedAt: string;
}

interface MappingFile {
  version: 1;
  companies: CompanyLink[];
}

export function dataDir(): string {
  return process.env.BRIDGE_DATA_DIR?.trim() || path.join(os.homedir(), ".ninja-cw-bridge");
}

function mappingPath(): string {
  return path.join(dataDir(), "mapping.json");
}

export async function loadMappings(): Promise<CompanyLink[]> {
  try {
    const raw = await fs.readFile(mappingPath(), "utf8");
    const parsed = JSON.parse(raw) as MappingFile;
    return Array.isArray(parsed.companies) ? parsed.companies : [];
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw new Error(`Could not read ${mappingPath()}: ${(e as Error).message}`);
  }
}

export async function saveMappings(links: CompanyLink[]): Promise<string> {
  await fs.mkdir(dataDir(), { recursive: true });
  const file: MappingFile = { version: 1, companies: [...links].sort((a, b) => a.ninjaOrgName.localeCompare(b.ninjaOrgName)) };
  const tmp = `${mappingPath()}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(file, null, 2), "utf8");
  await fs.rename(tmp, mappingPath());
  return mappingPath();
}

/** Insert or replace links (one per Ninja org, one per CW company). */
export function upsertLinks(existing: CompanyLink[], incoming: CompanyLink[]): CompanyLink[] {
  const out = existing.filter(
    (e) => !incoming.some((i) => i.ninjaOrgId === e.ninjaOrgId || i.cwCompanyId === e.cwCompanyId),
  );
  return [...out, ...incoming];
}

export const DEFAULT_TYPE_MAP: Record<string, string> = {
  WINDOWS_WORKSTATION: "Workstation",
  MAC: "Workstation",
  LINUX_WORKSTATION: "Workstation",
  WINDOWS_SERVER: "Server",
  LINUX_SERVER: "Server",
  MAC_SERVER: "Server",
  VMWARE_VM_HOST: "Server",
  HYPERV_VMM_HOST: "Server",
  VMWARE_VM_GUEST: "Server",
  HYPERV_VMM_GUEST: "Server",
  NMS_SWITCH: "Switch",
  NMS_ROUTER: "Router",
  NMS_FIREWALL: "Firewall",
  NMS_WAP: "Wireless Access Point",
  NMS_PRINTER: "Printer",
};

export function typeMap(): Record<string, string> {
  const raw = process.env.BRIDGE_CONFIG_TYPE_MAP?.trim();
  if (!raw) return DEFAULT_TYPE_MAP;
  try {
    return { ...DEFAULT_TYPE_MAP, ...(JSON.parse(raw) as Record<string, string>) };
  } catch {
    console.error("BRIDGE_CONFIG_TYPE_MAP is not valid JSON — using defaults.");
    return DEFAULT_TYPE_MAP;
  }
}

export const ticketPrefix = () => process.env.BRIDGE_TICKET_PREFIX?.trim() || "[NinjaOne]";
export const defaultBoard = () => process.env.BRIDGE_TICKET_BOARD?.trim() || undefined;
export const defaultConfigStatus = () => process.env.BRIDGE_CONFIG_STATUS?.trim() || undefined;
