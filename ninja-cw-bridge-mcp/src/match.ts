/**
 * Pure matching logic (no I/O) — companies by name, devices to configurations by
 * serial / MAC / hostname, and field drift between the two systems.
 */
import type { NinjaDevice, NinjaOrg } from "./ninja.js";
import { deviceName } from "./ninja.js";
import type { CwCompany, CwConfiguration } from "./cw.js";

// ─── Companies ────────────────────────────────────────────────────────────────

const COMPANY_SUFFIXES = new Set([
  "inc", "incorporated", "llc", "llp", "lp", "ltd", "limited", "corp", "corporation", "co", "company",
  "plc", "pc", "pllc", "gmbh", "ag", "sa", "bv", "pty", "the", "group", "holdings",
]);

export function normalizeCompanyName(name: string): string {
  return name
    .toLowerCase()
    .replace(/&/g, " and ")
    .replace(/[^a-z0-9 ]+/g, " ")
    .split(/\s+/)
    .filter((w) => w && !COMPANY_SUFFIXES.has(w))
    .join(" ")
    .trim();
}

function tokenSimilarity(a: string, b: string): number {
  const ta = new Set(a.split(" ").filter(Boolean));
  const tb = new Set(b.split(" ").filter(Boolean));
  if (!ta.size || !tb.size) return 0;
  let inter = 0;
  for (const t of ta) if (tb.has(t)) inter++;
  return inter / Math.max(ta.size, tb.size);
}

export type CompanyMatchKind = "exact" | "normalized" | "fuzzy" | "none";

export interface CompanyMatch {
  org: NinjaOrg;
  company?: CwCompany;
  kind: CompanyMatchKind;
  score: number;
  alternatives: CwCompany[];
}

export function matchCompanies(orgs: NinjaOrg[], companies: CwCompany[]): CompanyMatch[] {
  const byExact = new Map<string, CwCompany[]>();
  const byNorm = new Map<string, CwCompany[]>();
  const normCache = new Map<number, string>();
  for (const c of companies) {
    const e = c.name.trim().toLowerCase();
    const n = normalizeCompanyName(c.name);
    normCache.set(c.id, n);
    byExact.set(e, [...(byExact.get(e) ?? []), c]);
    if (n) byNorm.set(n, [...(byNorm.get(n) ?? []), c]);
  }

  return orgs.map((org) => {
    const exact = byExact.get(org.name.trim().toLowerCase()) ?? [];
    if (exact.length === 1) return { org, company: exact[0], kind: "exact", score: 1, alternatives: [] };

    const n = normalizeCompanyName(org.name);
    const norm = n ? byNorm.get(n) ?? [] : [];
    if (norm.length === 1) return { org, company: norm[0], kind: "normalized", score: 0.95, alternatives: [] };
    if (exact.length > 1 || norm.length > 1) {
      // Ambiguous: several CW companies share the name — never auto-pick.
      return { org, kind: "none", score: 0, alternatives: (exact.length ? exact : norm).slice(0, 5) };
    }

    const scored = companies
      .map((c) => ({ c, s: tokenSimilarity(n, normCache.get(c.id) ?? "") }))
      .filter((x) => x.s >= 0.5)
      .sort((a, b) => b.s - a.s);
    if (scored.length && scored[0].s >= 0.75 && (scored.length === 1 || scored[0].s > scored[1].s)) {
      return { org, company: scored[0].c, kind: "fuzzy", score: scored[0].s, alternatives: scored.slice(1, 4).map((x) => x.c) };
    }
    return { org, kind: "none", score: 0, alternatives: scored.slice(0, 4).map((x) => x.c) };
  });
}

// ─── Devices ↔ configurations ─────────────────────────────────────────────────

/** Serials that OEMs/hypervisors ship as placeholders — useless for matching. */
const JUNK_SERIALS = new Set([
  "", "0", "00000000", "000000000000", "none", "n a", "na", "null", "unknown", "default string",
  "to be filled by o e m", "to be filled by oem", "system serial number", "chassis serial number",
  "not specified", "not applicable", "invalid", "123456789", "1234567890", "serial number",
]);

export function normalizeSerial(s: string | undefined): string | undefined {
  if (!s) return undefined;
  const plain = s.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  if (JUNK_SERIALS.has(plain) || /^0+$/.test(plain.replace(/ /g, ""))) return undefined;
  const compact = plain.replace(/ /g, "");
  return compact.length >= 4 ? compact : undefined;
}

export function normalizeMac(m: string | undefined): string | undefined {
  if (!m) return undefined;
  const hex = m.toLowerCase().replace(/[^0-9a-f]/g, "");
  if (hex.length !== 12 || /^0+$/.test(hex) || hex === "ffffffffffff") return undefined;
  return hex;
}

/** Hostname without domain, lower-case. */
export function normalizeHost(n: string | undefined): string | undefined {
  if (!n) return undefined;
  const h = n.trim().toLowerCase().split(".")[0].replace(/\s+/g, "");
  return h || undefined;
}

function deviceSerials(d: NinjaDevice): string[] {
  return [d.system?.serialNumber, d.system?.biosSerialNumber].map(normalizeSerial).filter((x): x is string => !!x);
}

function deviceMacs(d: NinjaDevice): string[] {
  return (d.macAddresses ?? []).map(normalizeMac).filter((x): x is string => !!x);
}

function deviceHosts(d: NinjaDevice): string[] {
  return [...new Set([d.systemName, d.displayName, d.dnsName, d.netbiosName].map(normalizeHost).filter((x): x is string => !!x))];
}

export type DeviceMatchMethod = "serial" | "mac" | "name";

export interface DevicePair {
  device: NinjaDevice;
  config: CwConfiguration;
  method: DeviceMatchMethod;
  drift: FieldDrift[];
}

export interface DeviceMatchResult {
  matched: DevicePair[];
  ninjaOnly: NinjaDevice[];
  cwOnly: CwConfiguration[];
  /** CW configurations that two or more Ninja devices pointed at (first match kept). */
  conflicts: Array<{ config: CwConfiguration; devices: NinjaDevice[] }>;
}

export function matchDevices(devices: NinjaDevice[], configs: CwConfiguration[]): DeviceMatchResult {
  const bySerial = new Map<string, CwConfiguration[]>();
  const byMac = new Map<string, CwConfiguration[]>();
  const byName = new Map<string, CwConfiguration[]>();
  const add = (m: Map<string, CwConfiguration[]>, k: string | undefined, c: CwConfiguration) => {
    if (k) m.set(k, [...(m.get(k) ?? []), c]);
  };
  for (const c of configs) {
    add(bySerial, normalizeSerial(c.serialNumber), c);
    add(byMac, normalizeMac(c.macAddress), c);
    add(byName, normalizeHost(c.name), c);
  }

  const claimed = new Map<number, DevicePair>();
  const conflictMap = new Map<number, NinjaDevice[]>();
  const ninjaOnly: NinjaDevice[] = [];

  const unique = (list: CwConfiguration[] | undefined) => (list && list.length === 1 ? list[0] : undefined);

  for (const d of devices) {
    let hit: { config: CwConfiguration; method: DeviceMatchMethod } | undefined;
    for (const s of deviceSerials(d)) {
      const c = unique(bySerial.get(s));
      if (c) { hit = { config: c, method: "serial" }; break; }
    }
    if (!hit) for (const m of deviceMacs(d)) {
      const c = unique(byMac.get(m));
      if (c) { hit = { config: c, method: "mac" }; break; }
    }
    if (!hit) for (const h of deviceHosts(d)) {
      const c = unique(byName.get(h));
      if (c) { hit = { config: c, method: "name" }; break; }
    }

    if (!hit) {
      ninjaOnly.push(d);
      continue;
    }
    const existing = claimed.get(hit.config.id);
    if (existing) {
      conflictMap.set(hit.config.id, [...(conflictMap.get(hit.config.id) ?? [existing.device]), d]);
      ninjaOnly.push(d);
      continue;
    }
    claimed.set(hit.config.id, { device: d, config: hit.config, method: hit.method, drift: computeDrift(d, hit.config) });
  }

  return {
    matched: [...claimed.values()],
    ninjaOnly,
    cwOnly: configs.filter((c) => !claimed.has(c.id)),
    conflicts: [...conflictMap.entries()].map(([id, ds]) => ({ config: configs.find((c) => c.id === id)!, devices: ds })),
  };
}

// ─── Drift ────────────────────────────────────────────────────────────────────

/** CW configuration fields the bridge keeps in sync from NinjaOne. */
export type SyncField = "serialNumber" | "macAddress" | "ipAddress" | "osInfo" | "modelNumber";

export interface FieldDrift {
  field: SyncField;
  cw: string;
  ninja: string;
}

/** The value NinjaOne says each synced field should have (undefined = Ninja has nothing). */
export function ninjaValues(d: NinjaDevice): Record<SyncField, string | undefined> {
  const serial = [d.system?.serialNumber, d.system?.biosSerialNumber].find((s) => normalizeSerial(s));
  const mac = (d.macAddresses ?? []).find((m) => normalizeMac(m));
  const ip = (d.ipAddresses ?? []).find((a) => /^\d+\.\d+\.\d+\.\d+$/.test(a) && !a.startsWith("169.254.") && a !== "127.0.0.1");
  return {
    serialNumber: serial?.trim(),
    macAddress: mac ? formatMac(mac) : undefined,
    ipAddress: ip,
    osInfo: d.os?.name?.trim() || undefined,
    modelNumber: d.system?.model?.trim() || undefined,
  };
}

function formatMac(m: string): string {
  const hex = normalizeMac(m)!;
  return hex.match(/../g)!.join(":").toUpperCase();
}

export function computeDrift(d: NinjaDevice, c: CwConfiguration): FieldDrift[] {
  const want = ninjaValues(d);
  const drift: FieldDrift[] = [];
  const check = (field: SyncField, same: (cwVal: string, nVal: string) => boolean) => {
    const nVal = want[field];
    if (!nVal) return; // never blank out CW data because Ninja lacks it
    const cwVal = (c[field] ?? "").toString().trim();
    if (!cwVal || !same(cwVal, nVal)) drift.push({ field, cw: cwVal || "(empty)", ninja: nVal });
  };
  check("serialNumber", (a, b) => normalizeSerial(a) === normalizeSerial(b));
  check("macAddress", (a) => {
    const cwMac = normalizeMac(a);
    return !!cwMac && (d.macAddresses ?? []).some((m) => normalizeMac(m) === cwMac);
  });
  check("ipAddress", (a) => (d.ipAddresses ?? []).includes(a));
  check("osInfo", (a, b) => a.toLowerCase().includes(b.toLowerCase()) || b.toLowerCase().includes(a.toLowerCase()));
  check("modelNumber", (a, b) => a.toLowerCase() === b.toLowerCase());
  return drift;
}

/** Short label used in reports. */
export function deviceLabel(d: NinjaDevice): string {
  return `${deviceName(d)} (Ninja #${d.id})`;
}
