/**
 * Minimal NinjaOne API v2 client (client-credentials OAuth) — just what the bridge needs.
 *
 *   NINJAONE_CLIENT_ID / NINJAONE_CLIENT_SECRET   API Services (machine-to-machine) app
 *   NINJAONE_REGION                               us (default) | eu | oc
 *   NINJAONE_BASE_URL                             optional full override (on-prem / testing)
 */
import { fetchWithRetry, withQuery, ApiError, type Query } from "./http.js";

const REGIONS: Record<string, string> = {
  us: "https://app.ninjarmm.com",
  eu: "https://eu.ninjarmm.com",
  oc: "https://oc.ninjarmm.com",
};

export interface NinjaOrg {
  id: number;
  name: string;
  description?: string;
}

export interface NinjaDevice {
  id: number;
  organizationId: number;
  nodeClass?: string;
  offline?: boolean;
  displayName?: string;
  systemName?: string;
  dnsName?: string;
  netbiosName?: string;
  lastContact?: number | string;
  ipAddresses?: string[];
  macAddresses?: string[];
  publicIp?: string;
  os?: { name?: string; manufacturer?: string; needsReboot?: boolean; buildNumber?: string };
  system?: { manufacturer?: string; model?: string; serialNumber?: string; biosSerialNumber?: string };
}

export interface NinjaAlert {
  uid: string;
  deviceId?: number;
  message?: string;
  subject?: string;
  sourceType?: string;
  severity?: string;
  priority?: string;
  createTime?: number;
  updateTime?: number;
  created?: number;
}

export interface NinjaVolume {
  name?: string;
  label?: string;
  capacity?: number;
  freeSpace?: number;
}

interface TokenResponse {
  access_token: string;
  expires_in: number;
}

let token: string | null = null;
let tokenExpiresAt = 0;

export function ninjaConfigured(): boolean {
  return Boolean(process.env.NINJAONE_CLIENT_ID && process.env.NINJAONE_CLIENT_SECRET);
}

export function ninjaBaseUrl(): string {
  const override = process.env.NINJAONE_BASE_URL?.trim().replace(/\/+$/, "");
  if (override) return override;
  const region = (process.env.NINJAONE_REGION || "us").toLowerCase();
  const base = REGIONS[region];
  if (!base) throw new Error(`Invalid NINJAONE_REGION '${region}'. Use one of: ${Object.keys(REGIONS).join(", ")}.`);
  return base;
}

async function getToken(): Promise<string> {
  if (token && Date.now() < tokenExpiresAt - 60_000) return token;
  const id = process.env.NINJAONE_CLIENT_ID;
  const secret = process.env.NINJAONE_CLIENT_SECRET;
  if (!id || !secret) throw new Error("NinjaOne is not configured: set NINJAONE_CLIENT_ID and NINJAONE_CLIENT_SECRET.");
  const body = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: id,
    client_secret: secret,
    scope: "monitoring management",
  }).toString();
  const res = await fetchWithRetry<TokenResponse>(
    "NinjaOne",
    "POST",
    `${ninjaBaseUrl()}/ws/oauth/token`,
    { headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }, body },
    "/ws/oauth/token",
  );
  token = res.data.access_token;
  tokenExpiresAt = Date.now() + (res.data.expires_in || 3600) * 1000;
  return token;
}

async function request<T>(method: string, path: string, query?: Query, body?: unknown, retried = false): Promise<T> {
  const t = await getToken();
  const url = withQuery(`${ninjaBaseUrl()}/api/v2${path}`, query);
  try {
    const res = await fetchWithRetry<T>(
      "NinjaOne",
      method,
      url,
      {
        headers: { Authorization: `Bearer ${t}`, Accept: "application/json", "Content-Type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      },
      path,
    );
    return res.data;
  } catch (e) {
    // Token revoked / clock skew: mint a fresh one and retry exactly once.
    if (e instanceof ApiError && e.status === 401 && !retried) {
      token = null;
      tokenExpiresAt = 0;
      return request<T>(method, path, query, body, true);
    }
    throw e;
  }
}

/** Some Ninja endpoints return a bare array, others `{ results: [...] }`. */
function unwrap<T>(r: T[] | { results?: T[] } | undefined): T[] {
  if (!r) return [];
  return Array.isArray(r) ? r : r.results ?? [];
}

export const ninja = {
  get: <T>(path: string, query?: Query) => request<T>("GET", path, query),

  async organizations(): Promise<NinjaOrg[]> {
    const out: NinjaOrg[] = [];
    let after: number | undefined;
    for (let i = 0; i < 50; i++) {
      const page = unwrap(await request<NinjaOrg[]>("GET", "/organizations", { pageSize: 500, after }));
      out.push(...page);
      if (page.length < 500) break;
      after = page[page.length - 1].id;
    }
    return out;
  },

  async organization(id: number): Promise<NinjaOrg> {
    return request<NinjaOrg>("GET", `/organization/${id}`);
  },

  /** All devices in an org (devices-detailed carries system/os/IP/MAC). */
  async devicesInOrg(orgId: number): Promise<NinjaDevice[]> {
    const out: NinjaDevice[] = [];
    let after: number | undefined;
    for (let i = 0; i < 100; i++) {
      const page = unwrap(
        await request<NinjaDevice[]>("GET", "/devices-detailed", { df: `org = ${orgId}`, pageSize: 1000, after }),
      );
      out.push(...page);
      if (page.length < 1000) break;
      after = page[page.length - 1].id;
    }
    return out;
  },

  device: (id: number) => request<NinjaDevice>("GET", `/device/${id}`),

  /** Every device in the tenant, light fields only (id, org, names, class, offline). */
  async allDevices(): Promise<NinjaDevice[]> {
    const out: NinjaDevice[] = [];
    let after: number | undefined;
    for (let i = 0; i < 200; i++) {
      const page = unwrap(await request<NinjaDevice[]>("GET", "/devices", { pageSize: 1000, after }));
      out.push(...page);
      if (page.length < 1000) break;
      after = page[page.length - 1].id;
    }
    return out;
  },

  async searchDevices(q: string, limit = 10): Promise<NinjaDevice[]> {
    const r = await request<{ devices?: NinjaDevice[] } | NinjaDevice[]>("GET", "/devices/search", { q, limit });
    return Array.isArray(r) ? r : r.devices ?? [];
  },

  async alerts(deviceFilter?: string): Promise<NinjaAlert[]> {
    return unwrap(await request<NinjaAlert[]>("GET", "/alerts", { df: deviceFilter }));
  },

  async deviceAlerts(deviceId: number): Promise<NinjaAlert[]> {
    return unwrap(await request<NinjaAlert[]>("GET", `/device/${deviceId}/alerts`));
  },

  async volumes(deviceId: number): Promise<NinjaVolume[]> {
    return unwrap(await request<NinjaVolume[]>("GET", `/device/${deviceId}/volumes`));
  },

  async pendingOsPatches(deviceId: number): Promise<Array<{ name?: string; severity?: string; kbNumber?: string }>> {
    return unwrap(await request<Array<{ name?: string }>>("GET", `/device/${deviceId}/os-patches`, { status: "PENDING" }));
  },

  async lastLoggedOnUser(deviceId: number): Promise<string | undefined> {
    const r = await request<{ userName?: string } | undefined>("GET", `/device/${deviceId}/last-logged-on-user`);
    return r?.userName;
  },

  async antivirusStatus(deviceId: number): Promise<Array<{ productName?: string; productState?: string; definitionStatus?: string }>> {
    return unwrap(await request<Array<{ productName?: string }>>("GET", "/queries/antivirus-status", { df: `id = ${deviceId}` }));
  },

  async dashboardUrl(deviceId: number): Promise<string | undefined> {
    try {
      const r = await request<{ url?: string } | string>("GET", `/device/${deviceId}/dashboard-url`);
      return typeof r === "string" ? r : r?.url;
    } catch {
      return undefined;
    }
  },
};

/** Best display name for a device. */
export function deviceName(d: NinjaDevice): string {
  return d.displayName || d.systemName || d.dnsName || d.netbiosName || `device-${d.id}`;
}

/** Ninja lastContact is epoch seconds (sometimes fractional, sometimes a string). */
export function fmtEpoch(v: number | string | undefined): string {
  if (v === undefined || v === null || v === "") return "unknown";
  const n = Number(v);
  if (!Number.isFinite(n)) return String(v);
  return new Date(n * 1000).toISOString().replace(".000Z", "Z");
}
