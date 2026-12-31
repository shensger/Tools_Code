#!/usr/bin/env python3
"""Import a FortiGate (standalone or active-passive HA pair) into NetBox from saved read-only output.

Preview by default; writes only with --apply. Updates changes, never duplicates or deletes.
Input dir files: status, ha, if-config, transceiver, lldp (.txt). No policies, VPNs or keys are read.
"""
import argparse, collections, ipaddress, json, os, re, ssl, sys, urllib.error, urllib.parse, urllib.request
p = argparse.ArgumentParser()
p.add_argument('--data', required=True); p.add_argument('--site', required=True); p.add_argument('--tenant', required=True)
p.add_argument('--role', default='Firewall'); p.add_argument('--mgmt-ip', required=True)
p.add_argument('--peer-lldp', help='Junos "show lldp neighbors" of the attached switch, used to cable the HA secondary')
p.add_argument('--peer-name', help='NetBox name of that switch')
p.add_argument('--name', help='NetBox name, when the hostname is not a useful one')
p.add_argument('--skip-ip', action='append', default=[], help='ignore this address, e.g. a factory default; repeatable')
p.add_argument('--chassis', action='append', default=[], metavar='MAC=NETBOX_NAME', help='tell apart HA units that share a hostname in LLDP; repeatable')
p.add_argument('--url', default='https://netbox.example.com')
p.add_argument('--ca', default='/opt/netbox-docker/proxy/certs/netbox.crt')
p.add_argument('--token-file', default='/root/netbox-api-token')
p.add_argument('--apply', action='store_true')
a = p.parse_args()
TOKEN = open(a.token_file).read().strip(); CTX = ssl.create_default_context(cafile=a.ca)
def lines(f): return open(f, encoding='utf-8-sig', errors='replace').read().splitlines() if os.path.exists(f) else []
def read(n): return lines(os.path.join(a.data, n + '.txt'))
def api(method, path, data=None):
    if method != 'GET' and not a.apply: raise RuntimeError('write attempted in preview')
    r = urllib.request.Request(a.url + '/api/' + path, method=method, data=json.dumps(data).encode() if data is not None else None,
        headers={'Authorization': TOKEN, 'Content-Type': 'application/json', 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(r, context=CTX, timeout=60) as x: return json.loads(x.read() or b'null')
    except urllib.error.HTTPError as e: sys.exit(f'{method} {path} failed: {e.code} {e.read().decode()[:600]}')
def norm(v):
    if isinstance(v, dict): return v.get('id', v.get('value'))
    if isinstance(v, list): return sorted(norm(x) for x in v)
    return v
new, changed, same = collections.Counter(), [], collections.Counter()
def ensure(kind, path, lookup, data):
    found = [] if None in lookup.values() else api('GET', path + '?' + urllib.parse.urlencode(lookup))['results']
    if len(found) > 1: sys.exit(f'{kind}: lookup {lookup} matched {len(found)} objects; stopping')
    if not found:
        new[kind] += 1
        return api('POST', path, data) if a.apply else {'id': None}
    o = found[0]; diff = {k: v for k, v in data.items() if norm(o.get(k)) != norm(v)}
    if diff:
        changed.append(f"{kind} {o.get('display')}: " + ', '.join(f'{k}: {norm(o.get(k))} -> {v}' for k, v in diff.items()))
        if a.apply: o = api('PATCH', f"{path}{o['id']}/", diff)
    else: same[kind] += 1
    return o
slug = lambda s: re.sub(r'[^a-z0-9]+', '-', s.lower()).strip('-')

st_txt, ha_txt = '\n'.join(read('status')), '\n'.join(read('ha'))
model, fos = re.search(r'Version: (FortiGate-\S+) v([\d.]+)', st_txt).groups()
host = re.search(r'Hostname: (\S+)', st_txt)[1]; serial = re.search(r'Serial-Number: (\S+)', st_txt)[1]
real, host = host, a.name or host
sec = re.search(r'^Secondary: (\w+), HA operating', ha_txt, re.M)
units = [(host, serial, 'HA primary (active-passive)' if sec else '')] + ([(host + '-secondary', sec[1], 'HA secondary (active-passive)')] if sec else [])

if real != host: units = [(n, s, (d + ', ' if d else '') + f'hostname {real}') if n == host else (n, s, d) for n, s, d in units]
cfg, cur, sub = collections.OrderedDict(), None, False
for l in read('if-config'):
    ind, s = len(l) - len(l.lstrip()), l.strip()
    if ind == 4 and (m := re.match(r'edit "?(.+?)"?$', s)): cur = cfg.setdefault(m[1], {'ip': [], 'member': []}); continue
    if cur is None: continue
    if m := re.match(r'set ip (\S+) (\S+)$', s):
        if m[1] != '0.0.0.0' and m[1] not in a.skip_ip: cur['ip'].append(str(ipaddress.ip_interface(f'{m[1]}/{m[2]}')))
    elif m := re.match(r'set member (.+)$', s): cur['member'] = re.findall(r'"(.+?)"', m[1])
    elif ind == 8 and (m := re.match(r'set (type|alias|description|status|interface|vlanid|vrf|mtu) "?(.*?)"?$', s)): cur[m[1]] = m[2]
cfg = collections.OrderedDict((n, d) for n, d in cfg.items() if (d.get('type') != 'tunnel' or 'interface' in d) and n != 'modem' and not n.startswith('npu'))
lag_of = {m: n for n, d in cfg.items() if d.get('type') == 'aggregate' for m in d['member']}
def itype(n, d):
    if d.get('type') == 'aggregate': return 'lag'
    if d.get('type') != 'physical': return 'virtual'
    if re.fullmatch(r'x\d+', n): return '10gbase-x-sfpp'
    m = re.fullmatch(r'port(\d+)', n)
    if model.endswith('-500E'): return '1000base-t' if n in ('ha', 'mgmt') or (m and int(m[1]) <= 8) else '1000base-x-sfp'
    return '1000base-x-sfp' if m and 17 <= int(m[1]) <= 24 else '1000base-t'   # 200F/201F port layout
if not re.search(r'-(20[01]F|500E)$', model): sys.exit(f'{model}: port types are only mapped for the 200F, 201F and 500E; add this model first')

mf = ensure('manufacturer', 'dcim/manufacturers/', {'slug': 'fortinet'}, {'name': 'Fortinet', 'slug': 'fortinet'})['id']
dt = ensure('device type', 'dcim/device-types/', {'slug': slug(model)}, {'manufacturer': mf, 'model': model, 'slug': slug(model), 'u_height': 1})['id']
role = ensure('device role', 'dcim/device-roles/', {'slug': slug(a.role)}, {'name': a.role, 'slug': slug(a.role)})['id']
pf = ensure('platform', 'dcim/platforms/', {'slug': slug('fortios-' + fos)}, {'name': 'FortiOS ' + fos, 'slug': slug('fortios-' + fos), 'manufacturer': mf})['id']
tn = ensure('tenant', 'tenancy/tenants/', {'slug': slug(a.tenant)}, {'name': a.tenant, 'slug': slug(a.tenant)})['id']
st = ensure('site', 'dcim/sites/', {'slug': slug(a.site)}, {'name': a.site, 'slug': slug(a.site)})['id']
vlans = {v['vid']: v['id'] for v in api('GET', f'ipam/vlans/?limit=1000&site_id={st}')['results']} if st else {}
if st: vlans.update({v['vid']: v['id'] for v in api('GET', f'ipam/vlans/?limit=1000&group={slug(a.site)}')['results']})
I, dev, prim = {}, {}, None
order = sorted(cfg, key=lambda n: (0 if cfg[n].get('type') == 'aggregate' else 1 if cfg[n].get('type') == 'physical' else 2))
for u, (nm, sn, ds) in enumerate(units):
    dev[u] = ensure('device', 'dcim/devices/', {'name': nm, 'site_id': st}, {'name': nm, 'device_type': dt, 'role': role, 'platform': pf, 'serial': sn, 'site': st, 'tenant': tn, 'status': 'active', 'description': ds})['id']
    for n in order:
        d = cfg[n]
        if u and itype(n, d) == 'virtual': continue          # shared config lives on the primary
        b = {'device': dev[u], 'name': n, 'type': itype(n, d), 'enabled': d.get('status') != 'down', 'description': d.get('description') or d.get('alias', ''), 'mgmt_only': n == 'mgmt'}
        if n in lag_of: b['lag'] = I[(u, lag_of[n])]
        if d.get('vlanid'):
            b.update(parent=I[(u, d['interface'])], mode='tagged', tagged_vlans=[vlans[int(d['vlanid'])]] if int(d['vlanid']) in vlans else [])
        vrf = None
        if d.get('vrf') and d['vrf'] != '0':
            vn = f"{host} vrf {d['vrf']}"
            vrf = ensure('VRF', 'ipam/vrfs/', {'name': vn}, {'name': vn, 'tenant': tn})['id']; b['vrf'] = vrf
        I[(u, n)] = ensure('interface', 'dcim/interfaces/', {'device_id': dev[u], 'name': n}, b)['id']
        if u: continue
        for ip in d['ip']:
            net = str(ipaddress.ip_interface(ip).network)
            isvrf = bool(d.get('vrf') and d['vrf'] != '0')
            if not isvrf: ensure('prefix', 'ipam/prefixes/', {'prefix': net, 'vrf_id': 'null'}, {'prefix': net, 'status': 'active', 'tenant': tn, 'scope_type': 'dcim.site', 'scope_id': st})
            ex = [] if isvrf else api('GET', 'ipam/ip-addresses/?' + urllib.parse.urlencode({'address': ip, 'vrf_id': 'null'}))['results']
            if ex and ex[0].get('assigned_object') and ex[0]['assigned_object_id'] != I[(u, n)]:
                print('IP CONFLICT (left alone):', ip, 'already on', ex[0]['assigned_object']['display']); continue
            q = {'address': ip, 'vrf_id': vrf if isvrf else 'null'}
            o = ensure('IP address', 'ipam/ip-addresses/', q, {'address': ip, 'vrf': vrf, 'status': 'active', 'tenant': tn, 'assigned_object_type': 'dcim.interface', 'assigned_object_id': I[(u, n)]})
            if ip.split('/')[0] == a.mgmt_ip: prim = o['id']
if a.apply and prim: api('PATCH', f'dcim/devices/{dev[0]}/', {'primary_ip4': prim})
opt, k = {}, None
for l in read('transceiver'):
    if m := re.search(r'Interface (\S+) - (.*)$', l): k = m[1] if 'not detected' not in m[2] else None
    elif k and (m := re.match(r'\s+(Vendor Name|Part No\.|Serial No\.)\s*:\s*(\S.*?)\s*$', l)): opt.setdefault(k, {})[m[1]] = m[2]
for n, o in opt.items():
    ensure('optic', 'dcim/inventory-items/', {'device_id': dev[0], 'name': f'Transceiver {n}'}, {'device': dev[0], 'name': f'Transceiver {n}', 'part_id': o.get('Part No.', ''), 'serial': o.get('Serial No.', ''), 'description': o.get('Vendor Name', ''), 'discovered': True})

# cables: LLDP only, to neighbors already in NetBox
def peer_port(name, port):
    r = api('GET', 'dcim/devices/?' + urllib.parse.urlencode({'name': name}))['results']
    if not r and re.fullmatch(r'[\d.]+', name): r = [x for x in api('GET', 'dcim/devices/?limit=1000')['results'] if (x.get('primary_ip4') or {}).get('address', '').split('/')[0] == name]
    if len(r) != 1: return None
    q = {'name': port, **({'virtual_chassis_id': r[0]['virtual_chassis']['id']} if r[0].get('virtual_chassis') else {'device_id': r[0]['id']})}
    r = [x for x in api('GET', 'dcim/interfaces/?' + urllib.parse.urlencode(q))['results'] if x['name'] == port]
    return r[0] if len(r) == 1 else None
want, skipped = [], collections.Counter()
chassis = {k.lower(): v for k, v in (x.split('=', 1) for x in a.chassis)}
for l in read('lldp'):
    if m := re.search(r"port '(.+?)' .*chassis (\S+) port '(.+?)' system '(.+?)'", l): want.append((0, m[1], chassis.get(m[2].lower(), m[4]), m[3]))
if a.peer_lldp and sec:
    mine = {w[3] for w in want}
    for l in lines(a.peer_lldp):
        c = l.split()
        if len(c) == 5 and c[4] == host and c[0] not in mine: want.append((1, c[3], a.peer_name, c[0]))
for u, n, rn, rp in want:
    r = peer_port(rn, rp)
    if not r or (u, n) not in I: skipped[rn] += 1; continue
    loc = api('GET', f'dcim/interfaces/{I[(u, n)]}/') if I[(u, n)] else {}
    if loc.get('cable') or r.get('cable'):
        if loc.get('cable') and r.get('cable') and loc['cable']['id'] == r['cable']['id']: same['cable'] += 1
        else: print('CABLE CONFLICT (left alone):', units[u][0], n, '->', rn, rp)
        continue
    new['cable'] += 1; print('CABLE:', units[u][0], n, '->', r['device']['name'], rp)
    if a.apply: api('POST', 'dcim/cables/', {'a_terminations': [{'object_type': 'dcim.interface', 'object_id': I[(u, n)]}], 'b_terminations': [{'object_type': 'dcim.interface', 'object_id': r['id']}], 'status': 'connected', 'tenant': tn})
print('NEIGHBORS NOT IN NETBOX (no cable):', dict(skipped))
print('MODE:', 'APPLIED' if a.apply else 'PREVIEW (nothing written)'); print(model, 'FortiOS', fos, units)
print('NEW:', dict(new)); print('UNCHANGED:', dict(same)); print('CHANGED:', *(changed or ['none']), sep='\n  ')
if not a.apply: print('INTERFACES:', *[f"{n}: {itype(n, d)} {d.get('status', 'up')} {d['ip']} lag={lag_of.get(n)} vlan={d.get('vlanid')} vrf={d.get('vrf')} '{d.get('alias', '')}'" for n, d in cfg.items()], sep='\n  '); print('OPTICS:', opt)