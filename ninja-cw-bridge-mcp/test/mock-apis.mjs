// In-process fake NinjaOne (port 8788) and ConnectWise (port 8789) APIs for the bridge smoke test.
import { createServer } from "node:http";

export const state = {
  orgs: [
    { id: 1, name: "Acme Corp" },
    { id: 2, name: "Globex, LLC" },
    { id: 3, name: "Stark Industries Group" },
  ],
  devices: [
    { id: 101, organizationId: 1, nodeClass: "WINDOWS_WORKSTATION", systemName: "ACME-WS01", offline: false, lastContact: 1764990000.5,
      ipAddresses: ["10.0.0.11", "fe80::1"], macAddresses: ["00:11:22:33:44:55"], os: { name: "Windows 11 Pro", needsReboot: true },
      system: { manufacturer: "Dell Inc.", model: "Latitude 5440", serialNumber: "ABC123" } },
    { id: 102, organizationId: 1, nodeClass: "WINDOWS_SERVER", systemName: "ACME-SRV01", offline: false, lastContact: 1764990100,
      ipAddresses: ["10.0.0.5"], macAddresses: ["aa:bb:cc:dd:ee:01"], os: { name: "Windows Server 2022 Standard" },
      system: { manufacturer: "VMware, Inc.", model: "VMware7,1", serialNumber: "To be filled by O.E.M." } },
    { id: 103, organizationId: 1, nodeClass: "WINDOWS_WORKSTATION", systemName: "ACME-WS02", offline: true, lastContact: 1764000000,
      ipAddresses: ["10.0.0.12"], macAddresses: ["00:11:22:33:44:66"], os: { name: "Windows 11 Pro" },
      system: { manufacturer: "Lenovo", model: "ThinkPad T14", serialNumber: "XYZ999" } },
    { id: 104, organizationId: 1, nodeClass: "NMS_PRINTER", systemName: "ACME-PRN01", ipAddresses: ["10.0.0.50"] },
    { id: 201, organizationId: 2, nodeClass: "WINDOWS_WORKSTATION", systemName: "GLX-WS01", ipAddresses: ["10.2.0.10"], os: { name: "Windows 11 Pro" }, system: { serialNumber: "GLX0001" } },
  ],
  alerts: [
    { uid: "al-1", deviceId: 101, severity: "CRITICAL", subject: "Disk C: below 5% free", message: "Disk C: below 5% free (3.1 GB of 237 GB)", createTime: 1764991000 },
    { uid: "al-2", deviceId: 102, severity: "MAJOR", subject: "Service Spooler stopped", message: "Windows service Spooler is stopped", createTime: 1764991500 },
    { uid: "al-3", deviceId: 201, severity: "MINOR", subject: "Pending reboot", createTime: 1764991600 },
  ],
  companies: [
    { id: 10, identifier: "ACME", name: "Acme Corporation" },
    { id: 11, identifier: "GLOBEX", name: "Globex" },
    { id: 12, identifier: "STARKW", name: "Stark Industries West" },
    { id: 13, identifier: "OTHER", name: "Unrelated Client" },
  ],
  configs: [
    { id: 501, name: "acme-ws01", type: { id: 1, name: "Workstation" }, company: { id: 10 }, serialNumber: "ABC-123", ipAddress: "10.0.0.99", osInfo: "Windows 10 Pro", modelNumber: "Latitude 5440", activeFlag: true },
    { id: 502, name: "ACME-SRV01.acme.local", type: { id: 2, name: "Server" }, company: { id: 10 }, macAddress: "AA-BB-CC-DD-EE-01", ipAddress: "10.0.0.5", activeFlag: true },
    { id: 503, name: "OLD-LAPTOP", type: { id: 1, name: "Workstation" }, company: { id: 10 }, serialNumber: "OLD1", activeFlag: true },
    { id: 504, name: "Office 365 E3", type: { id: 9, name: "Software License" }, company: { id: 10 }, activeFlag: true },
  ],
  types: [{ id: 1, name: "Workstation" }, { id: 2, name: "Server" }, { id: 3, name: "Firewall" }, { id: 9, name: "Software License" }],
  statuses: [{ id: 1, description: "Active", defaultFlag: true, closedFlag: false }, { id: 2, description: "Retired", closedFlag: true }],
  tickets: [
    { id: 900, summary: "[NinjaOne] ACME-SRV01: Service Spooler stopped", company: { id: 10, name: "Acme Corporation" }, board: { name: "Help Desk" }, status: { name: "New" }, closedFlag: false },
    { id: 901, summary: "ACME-WS01 running slow", company: { id: 10, name: "Acme Corporation" }, board: { name: "Help Desk" }, status: { name: "In Progress" }, closedFlag: false },
    { id: 902, summary: "Server backups failing", company: { id: 10, name: "Acme Corporation" }, board: { name: "Help Desk" }, status: { name: "New" }, closedFlag: false },
  ],
  ticketConfigs: { 902: [502] },
  notes: [],
  writes: [],
};

let nextId = 5000;
const send = (res, code, body, headers = {}) => {
  res.writeHead(code, { "Content-Type": "application/json", ...headers });
  res.end(body === undefined ? "" : JSON.stringify(body));
};
async function readBody(req) {
  let b = "";
  for await (const c of req) b += c;
  if (!b) return undefined;
  try { return JSON.parse(b); } catch { return b; }
}

const ninja = createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const p = url.pathname;
  const q = Object.fromEntries(url.searchParams);
  const body = await readBody(req);
  if (p === "/ws/oauth/token") return send(res, 200, { access_token: "tok", expires_in: 3600 });
  if (req.headers.authorization !== "Bearer tok") return send(res, 401, { error: "unauthorized" });
  const api = p.replace("/api/v2", "");
  let m;
  const dev = (id) => state.devices.find((d) => d.id === +id);
  if (api === "/organizations") return send(res, 200, state.orgs);
  if ((m = api.match(/^\/organization\/(\d+)$/))) { const o = state.orgs.find((x) => x.id === +m[1]); return o ? send(res, 200, o) : send(res, 404, { message: "no org" }); }
  if (api === "/devices-detailed") { const org = /org = (\d+)/.exec(q.df ?? "")?.[1]; return send(res, 200, state.devices.filter((d) => !org || d.organizationId === +org)); }
  if (api === "/devices") return send(res, 200, state.devices.map(({ id, organizationId, systemName, nodeClass, offline }) => ({ id, organizationId, systemName, nodeClass, offline })));
  if (api === "/devices/search") return send(res, 200, { devices: state.devices.filter((d) => (d.systemName ?? "").toLowerCase().includes((q.q ?? "").toLowerCase())) });
  if (api === "/alerts") { const org = /org = (\d+)/.exec(q.df ?? "")?.[1]; return send(res, 200, state.alerts.filter((a) => !org || dev(a.deviceId)?.organizationId === +org)); }
  if ((m = api.match(/^\/device\/(\d+)$/))) return dev(m[1]) ? send(res, 200, dev(m[1])) : send(res, 404, {});
  if ((m = api.match(/^\/device\/(\d+)\/alerts$/))) return send(res, 200, state.alerts.filter((a) => a.deviceId === +m[1]));
  if ((m = api.match(/^\/device\/(\d+)\/volumes$/))) return send(res, 200, +m[1] === 101 ? [{ name: "C:", capacity: 237e9, freeSpace: 3.1e9 }, { name: "D:", capacity: 500e9, freeSpace: 300e9 }] : [{ name: "C:", capacity: 100e9, freeSpace: 60e9 }]);
  if ((m = api.match(/^\/device\/(\d+)\/os-patches$/))) return send(res, 200, +m[1] === 101 ? [{ name: "2026-11 CU", kbNumber: "KB5050001", status: q.status }] : []);
  if ((m = api.match(/^\/device\/(\d+)\/last-logged-on-user$/))) return send(res, 200, { userName: "ACME\\jsmith" });
  if (api === "/queries/antivirus-status") return send(res, 200, { results: [{ deviceId: 101, productName: "Bitdefender", productState: "ON" }] });
  if ((m = api.match(/^\/device\/(\d+)\/dashboard-url$/))) return send(res, 200, { url: `https://app.ninjarmm.com/#/deviceDashboard/${m[1]}/overview` });
  send(res, 404, { message: `mock: no route ${req.method} ${api}`, body });
});

function filterByConditions(list, cond = "") {
  const company = /company\/id=(\d+)/.exec(cond)?.[1];
  const contains = /summary contains "((?:[^"\\]|\\.)*)"/.exec(cond)?.[1]?.replace(/\\(.)/g, "$1");
  const closed = /closedFlag=false/.test(cond);
  return list.filter((t) => (!company || t.company?.id === +company) && (!contains || t.summary.toLowerCase().includes(contains.toLowerCase())) && (!closed || !t.closedFlag));
}

const cwSrv = createServer(async (req, res) => {
  const url = new URL(req.url, "http://x");
  const p = url.pathname.replace("/v4_6_release/apis/3.0/", "");
  const q = Object.fromEntries(url.searchParams);
  if (!req.headers.authorization?.startsWith("Basic ") || !req.headers.clientid) return send(res, 401, { message: "auth" });
  const body = await readBody(req);
  let m;
  if (req.method !== "GET") state.writes.push({ method: req.method, path: p, body });
  if (p === "system/info") return send(res, 200, { version: "v2025.1.mock", cloudRegion: "NA" });
  if (p === "company/companies") {
    const ident = /identifier="([^"]+)"/.exec(q.conditions ?? "")?.[1];
    return send(res, 200, state.companies.filter((c) => !ident || c.identifier === ident));
  }
  if ((m = p.match(/^company\/companies\/(\d+)$/))) return send(res, 200, state.companies.find((c) => c.id === +m[1]));
  if (p === "company/configurations/types") return send(res, 200, state.types);
  if (p === "company/configurations/statuses") return send(res, 200, state.statuses);
  if (p === "company/configurations" && req.method === "GET") { const cid = /company\/id=(\d+)/.exec(q.conditions ?? "")?.[1]; return send(res, 200, state.configs.filter((c) => !cid || c.company?.id === +cid)); }
  if (p === "company/configurations" && req.method === "POST") {
    if (!body?.type?.id || !body?.company?.id || !body?.name) return send(res, 400, { message: "type, company and name required" });
    const c = { id: ++nextId, activeFlag: true, ...body }; state.configs.push(c); return send(res, 201, c);
  }
  if ((m = p.match(/^company\/configurations\/(\d+)$/)) && req.method === "PATCH") {
    const c = state.configs.find((x) => x.id === +m[1]);
    for (const op of body) c[op.path.slice(1)] = op.value;
    return send(res, 200, c);
  }
  if (p === "service/tickets" && req.method === "GET") return send(res, 200, filterByConditions(state.tickets, q.conditions));
  if (p === "service/tickets" && req.method === "POST") {
    if (!body?.board?.name || !body?.company?.id) return send(res, 400, { message: "board and company required" });
    const t = { id: ++nextId, closedFlag: false, status: { name: "New" }, ...body }; state.tickets.push(t); return send(res, 201, t);
  }
  if ((m = p.match(/^service\/tickets\/(\d+)$/))) { const t = state.tickets.find((x) => x.id === +m[1]); return t ? send(res, 200, t) : send(res, 404, { message: "no ticket" }); }
  if ((m = p.match(/^service\/tickets\/(\d+)\/configurations$/))) {
    if (req.method === "POST") { (state.ticketConfigs[m[1]] ??= []).push(body.id); return send(res, 201, state.configs.find((c) => c.id === body.id)); }
    return send(res, 200, (state.ticketConfigs[m[1]] ?? []).map((id) => state.configs.find((c) => c.id === id)));
  }
  if ((m = p.match(/^service\/tickets\/(\d+)\/notes$/)) && req.method === "POST") { const n = { id: ++nextId, ticketId: +m[1], ...body }; state.notes.push(n); return send(res, 201, n); }
  send(res, 404, { message: `mock: no route ${req.method} ${p}` });
});

export async function start() {
  await Promise.all([
    new Promise((r) => ninja.listen(8788, "127.0.0.1", r)),
    new Promise((r) => cwSrv.listen(8789, "127.0.0.1", r)),
  ]);
}
export function stop() {
  ninja.close();
  cwSrv.close();
}
