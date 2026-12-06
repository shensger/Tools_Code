/**
 * Shared HTTP plumbing for the NinjaOne and ConnectWise clients:
 * timeouts, 429 back-off (honours Retry-After), and a typed API error.
 */

export const REQUEST_TIMEOUT_MS = 30_000;
const MAX_429_RETRIES = 3;

export class ApiError extends Error {
  constructor(
    public readonly system: "NinjaOne" | "ConnectWise",
    public readonly status: number,
    public readonly method: string,
    public readonly path: string,
    public readonly body: unknown,
    public readonly retryAfterMs?: number,
  ) {
    super(`${system} ${method} ${path} failed with HTTP ${status}`);
    this.name = "ApiError";
  }

  /** Best-effort human message pulled out of the response body. */
  detail(): string {
    const b = this.body as Record<string, unknown> | string | undefined;
    if (!b) return "";
    if (typeof b === "string") return b.slice(0, 400);
    const parts: string[] = [];
    for (const k of ["message", "error", "error_description", "errorMessage"]) {
      if (typeof b[k] === "string") parts.push(b[k] as string);
    }
    const errs = b["errors"];
    if (Array.isArray(errs)) {
      for (const e of errs as Array<Record<string, unknown>>) {
        parts.push([e.field, e.message].filter(Boolean).join(": "));
      }
    }
    return parts.filter(Boolean).join(" | ") || JSON.stringify(b).slice(0, 400);
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export interface RawResponse<T> {
  data: T;
  headers: Headers;
  status: number;
}

/** One fetch with timeout + JSON parsing; throws ApiError on non-2xx. */
async function fetchOnce<T>(
  system: ApiError["system"],
  method: string,
  url: string,
  init: { headers: Record<string, string>; body?: string },
  pathForErrors: string,
): Promise<RawResponse<T>> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(url, { method, headers: init.headers, body: init.body, signal: controller.signal });
    const text = await res.text();
    let parsed: unknown = undefined;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = text;
      }
    }
    if (!res.ok) {
      const ra = Number(res.headers.get("retry-after"));
      const retryAfterMs = Number.isFinite(ra) && ra > 0 ? Math.min(ra, 60) * 1000 : undefined;
      throw new ApiError(system, res.status, method, pathForErrors, parsed, retryAfterMs);
    }
    return { data: parsed as T, headers: res.headers, status: res.status };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * fetchOnce + retry on HTTP 429. A 429 is rejected before processing, so it is
 * safe to retry writes as well.
 */
export async function fetchWithRetry<T>(
  system: ApiError["system"],
  method: string,
  url: string,
  init: { headers: Record<string, string>; body?: string },
  pathForErrors: string,
): Promise<RawResponse<T>> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await fetchOnce<T>(system, method, url, init, pathForErrors);
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 429 || attempt >= MAX_429_RETRIES) throw e;
      const wait = e.retryAfterMs ?? 2000 * 2 ** attempt;
      console.error(`${system} 429 on ${method} ${pathForErrors}; retrying in ${wait}ms (${attempt + 1}/${MAX_429_RETRIES})`);
      await sleep(wait);
    }
  }
}

export type Query = Record<string, string | number | boolean | undefined | null>;

export function withQuery(base: string, query?: Query): string {
  const url = new URL(base);
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v));
    }
  }
  return url.toString();
}

/** Turn any thrown error into an actionable message for the model. */
export function describeError(error: unknown): string {
  if (error instanceof ApiError) {
    const d = error.detail();
    const where = `${error.system} ${error.method} ${error.path}`;
    switch (error.status) {
      case 400:
        return `Error 400 from ${where}: ${d || "bad request"}. Check IDs, names and condition syntax.`;
      case 401:
        return error.system === "NinjaOne"
          ? `Error 401 from NinjaOne: credentials rejected. Check NINJAONE_CLIENT_ID / NINJAONE_CLIENT_SECRET and NINJAONE_REGION. ${d}`.trim()
          : `Error 401 from ConnectWise: credentials rejected. Check CW_COMPANY_ID, CW_PUBLIC_KEY, CW_PRIVATE_KEY and CW_CLIENT_ID. ${d}`.trim();
      case 403:
        return error.system === "NinjaOne"
          ? `Error 403 from ${where}: the NinjaOne API app is missing a scope (needs Monitoring + Management). ${d}`.trim()
          : `Error 403 from ${where}: the ConnectWise API member's security role does not allow this. ${d}`.trim();
      case 404:
        return `Error 404 from ${where}: not found. ${d}`.trim();
      case 429:
        return `Error 429 from ${error.system}: rate limited even after retries. Try again in a minute or narrow the request.`;
      default:
        return `Error ${error.status} from ${where}: ${d || "request failed"}`;
    }
  }
  if (error instanceof Error) {
    if (error.name === "AbortError") return `Error: request timed out after ${REQUEST_TIMEOUT_MS / 1000}s.`;
    if (/ENOTFOUND|ECONNREFUSED|EAI_AGAIN|fetch failed/.test(error.message)) {
      return `Error: could not reach the API host (${error.message}). Check NINJAONE_REGION / CW_SITE and network access.`;
    }
    return `Error: ${error.message}`;
  }
  return `Error: ${String(error)}`;
}
