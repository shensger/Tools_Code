#!/usr/bin/env python3
"""Import a Juniper (Junos) switch into NetBox from saved read-only show output.

Preview by default; writes only with --apply. Re-running updates changed fields,
never duplicates, and never deletes (extra NetBox interfaces are only reported).
Input dir files: version, vc, chassis, if-config, vlans-config, terse (.txt)
"""
import argparse, collections, ipaddress, json, os, re, ssl, sys, urllib.error, urllib.parse, urllib.request

p = argparse.ArgumentParser()
p.add_argument('--data', required=True); p.add_argument('--name', required=True)
p.add_argument('--site', required=True); p.add_argument('--tenant', required=True)
p.add_argument('--role', default='Core Switch'); p.add_argument('--mgmt-ip', required=True)
p.add_argument('--chassis', action='append', default=[], metavar='MAC=NETBOX_NAME', help='tell apart HA units that share a hostname in LLDP; repeatable')
p.add_argument('--url', default='https://netbox.example.com')
p.add_argument('--ca', default='/opt/netbox-docker/proxy/certs/netbox.crt')
p.add_argument('--token-file', default='/root/netbox-api-token')
p.add_argument('--apply', action='store_true')
a = p.parse_args()
TOKEN = open(a.token_file).read().strip()
CTX = ssl.create_default_context(cafile=a.ca)

def read(n):
    f = os.path.join(a.data, n + '.txt')
    return open(f, encoding='utf-8-sig', errors='replace').read().splitlines() if os.path.exists(f) else []

def api(method, path, data=None):
    if method != 'GET' and not a.apply: raise RuntimeError('write attempted in preview')
    r = urllib.request.Request(a.url + '/api/' + path, method=method,
        data=json.dumps(data).encode() if data is not None else None,
        headers={'Authorization': TOKEN, 'Content-Type': 'application/json', 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(r, context=CTX, timeout=60) as x: return json.loads(x.read() or b'null')
    except urllib.error.HTTPError as e:
        sys.exit(f'{method} {path} failed: {e.code} {e.read().decode()[:600]}')

def norm(v):
    if isinstance(v, dict): return v.get('id', v.get('value'))
    if isinstance(v, list): return sorted(norm(x) for x in v)
    return v

new, changed, same = collections.Counter(), [], collections.Counter()
def ensure(kind, path, lookup, data, keep=()):  # keep: fields set on create, never overwritten
    found = []
    if None not in lookup.values():
        found = api('GET', path + '?' + urllib.parse.urlencode(lookup))['results']
    if len(found) > 1: sys.exit(f'{kind}: lookup {lookup} matched {len(found)} objects; stopping')
    if not found:
        new[kind] += 1
        return api('POST', path, data) if a.apply else {'id': None}
    o = found[0]
    diff = {k: v for k, v in data.items() if k not in keep and norm(o.get(k)) != norm(v)}
    if diff:
        changed.append(f"{kind} {o.get('display')}: " + ', '.join(f'{k}: {norm(o.get(k))} -> {v}' for k, v in diff.items()))
        if a.apply: o = api('PATCH', f"{path}{o['id']}/", diff)
    else: same[kind] += 1
    return o
slug = lambda s: re.sub(r'[^a-z0-9]+', '-', s.lower()).strip('-')

# ---- parse ----
ver = '\n'.join(read('version'))
model = re.search(r'Model:\s*(\S+)', ver).group(1).upper()
junos = re.search(r'Junos:\s*(\S+)', ver).group(1)
members = {int(m[1]): (m[2], m[3]) for l in read('vc') if (m := re.match(r'(\d+) \(FPC \d+\)\s+Prsnt\s+(\S+)\s.*?(Master|Backup|Linecard)', l))}
if not members: sys.exit('no virtual-chassis members parsed')
master = next(k for k, v in members.items() if v[1] == 'Master')

vl = collections.defaultdict(dict)
for l in read('vlans-config'):
    if m := re.match(r'set vlans (\S+) (vlan-id|description|l3-interface) "?(.*?)"?$', l.strip()): vl[m[1]][m[2]] = m[3]
vid = {n: int(d['vlan-id']) for n, d in vl.items() if 'vlan-id' in d}
bad = []
def vids(tok):
    if tok in vid: return {vid[tok]}
    if m := re.fullmatch(r'(\d+)-(\d+)', tok): return {v for v in vid.values() if int(m[1]) <= v <= int(m[2])}
    if tok.isdigit() and int(tok) in vid.values(): return {int(tok)}
    bad.append(tok); return set()

ifs = collections.defaultdict(lambda: {'v': set(), 'ip': []})
for l in read('if-config'):
    m = re.match(r'set interfaces (\S+) (.*)$', l.strip())
    if not m: continue
    n, r = m[1], m[2]
    u = re.match(r'unit (\d+) (.*)$', r)
    if n == 'irb' and u: n, r = f'irb.{u[1]}', u[2]
    d = ifs[n]
    if x := re.match(r'description "?(.*?)"?$', r): d['desc'] = x[1]
    elif x := re.match(r'mtu (\d+)$', r): d['mtu'] = int(x[1])
    elif r == 'disable': d['off'] = True
    elif x := re.search(r'802\.3ad (ae\d+)$', r): d['lag'] = x[1]
    elif x := re.match(r'native-vlan-id (\d+)$', r): d['native'] = int(x[1])
    elif x := re.search(r'interface-mode (\w+)$', r): d['mode'] = x[1]
    elif x := re.search(r'vlan members (\S+)$', r): d['v'] |= vids(x[1])
    elif x := re.search(r'family inet address (\S+)', r): d['ip'].append(x[1])

optic, parts, fpc = {}, [], None
for l in read('chassis'):
    if m := re.match(r'FPC (\d+)', l): fpc, pic = int(m[1]), 0
    if m := re.match(r'\s+PIC (\d+)', l): pic = int(m[1])
    if fpc is None: continue
    if m := re.match(r'\s+Xcvr (\d+)\s+(?:.*\s)?(\S+)\s+(\S+)\s+(\S+)\s*$', l):
        optic[(fpc, pic, int(m[1]))] = m[4]; parts.append((fpc, f'Xcvr {fpc}/{pic}/{m[1]}', m[2], m[3], m[4]))
    if m := re.match(r'\s+(Power Supply \d+)\s+(?:REV \d+\s+)?(\S+)\s+(\S+)\s+(.+?)\s*$', l):
        parts.append((fpc, m[1], m[2], m[3], m[4]))
link = {}
for l in read('terse'):
    c = l.split()
    if len(c) >= 3 and c[1] in ('up', 'down') and '.' not in c[0]: link[c[0]] = (c[1], c[2])

# front-panel layout: (interface prefix, PIC, port count)
LAYOUT = {'QFX5200-32C-32Q': [('et', 0, 32)], 'EX3400-48T': [('ge', 0, 48), ('et', 1, 2), ('xe', 2, 4)], 'EX2300-48P': [('ge', 0, 48), ('xe', 1, 4)],
    'QFX5200-48Y': [('xe', 0, 48), ('et', 0, 6, 48)], 'QFX5120-32C': [('et', 0, 32), ('xe', 0, 2, 32)]}  # optional 4th value: first port number
if model not in LAYOUT: sys.exit(f'{model}: port layout not mapped yet; add it to LAYOUT first')
ports = {}
for f, pre, pc, n in [(f, x[0], x[1], n) for f in members for x in LAYOUT[model] for n in range(*((x[3], x[3] + x[2]) if len(x) > 3 else (x[2],)))]:
        et = f'{pre}-{f}/{pc}/{n}'
        kids = sorted(k for k in set(ifs) | set(link) if re.match(rf'(et|xe)-{f}/{pc}/{n}:', k))
        live = [k for k in kids if k in link]
        kids = [k for k in kids if k[:2] == (live[0] if live else 'xe')[:2]]  # 25G channels are et-, 10G channels are xe-
        if pre != 'ge' and et not in link:  # the same port is et- or xe- depending on its speed
            alt = ('xe' if pre == 'et' else 'et') + et[2:]
            if alt in link or (model.endswith('-48Y') and alt in ifs and et not in ifs and not kids): et = alt
        # Factory templates configure both forms; trust channels only when they are configured AND running
        use = kids if kids and (any(k in ifs for k in live) or (et not in ifs and et not in link)) else [et]
        if use == [et] and live: print('RUNNING CHANNELIZED BUT CONFIGURED AS ONE PORT:', et, {k: link[k] for k in live})
        for k in use: ports[k] = (f, pc, n)
vcp, cur = set(), None
for l in read('vc'):
    if m := re.match(r'(\d+) \(FPC', l): cur = int(m[1])
    if cur is not None and (m := re.search(r'vcp-255/(\d+)/(\d+)\s*$', l)): vcp.add((cur, int(m[1]), int(m[2])))
def itype(n):
    if n.startswith('ae'): return 'lag'
    if n.startswith(('irb', 'vme')): return 'virtual'
    if n.startswith('ge-'): return '1000base-t'
    if n.startswith('xe-'): return '10gbase-x-sfpp'
    if ':' in n or (model.endswith('-48Y') and ports[n][2] < 48): return '25gbase-x-sfp28'
    return '100gbase-x-qsfp28' if '100G' in optic.get(ports[n], '100G' if model.startswith(('QFX5200', 'QFX5120')) else '40G') else '40gbase-x-qsfpp'

# ---- write or preview ----
mf = ensure('manufacturer', 'dcim/manufacturers/', {'slug': 'juniper'}, {'name': 'Juniper', 'slug': 'juniper'})['id']
dt = ensure('device type', 'dcim/device-types/', {'slug': slug('juniper-' + model)}, {'manufacturer': mf, 'model': model, 'slug': slug('juniper-' + model), 'u_height': 1})['id']
role = ensure('device role', 'dcim/device-roles/', {'slug': slug(a.role)}, {'name': a.role, 'slug': slug(a.role)})['id']
pf = ensure('platform', 'dcim/platforms/', {'slug': slug('junos-' + junos)}, {'name': 'Junos ' + junos, 'slug': slug('junos-' + junos), 'manufacturer': mf})['id']
tn = ensure('tenant', 'tenancy/tenants/', {'slug': slug(a.tenant)}, {'name': a.tenant, 'slug': slug(a.tenant)})['id']
st = ensure('site', 'dcim/sites/', {'slug': slug(a.site)}, {'name': a.site, 'slug': slug(a.site), 'status': 'active', 'tenant': tn})['id']
vc = ensure('virtual chassis', 'dcim/virtual-chassis/', {'name': a.name}, {'name': a.name})['id']
dev = {}
for f, (sn, r) in members.items():
    nm = a.name if f == master else f'{a.name}-member{f}'
    dev[f] = ensure('device', 'dcim/devices/', {'name': nm, 'site_id': st}, {'name': nm, 'device_type': dt, 'role': role, 'platform': pf,
        'serial': sn, 'site': st, 'tenant': tn, 'status': 'active', 'virtual_chassis': vc, 'vc_position': f})['id']
if a.apply: api('PATCH', f'dcim/virtual-chassis/{vc}/', {'master': dev[master]})
vg = ensure('VLAN group', 'ipam/vlan-groups/', {'slug': slug(a.site)}, {'name': a.site, 'slug': slug(a.site), 'scope_type': 'dcim.site', 'scope_id': st})['id']
taken = {x['name']: x['vid'] for x in (api('GET', f'ipam/vlans/?group_id={vg}&limit=1000')['results'] if vg else [])}
def vname(n, i):  # names must be unique in a group
    if taken.setdefault(n, i) == i: return n
    print(f'VLAN NAME {n} already used for VLAN {taken[n]}; VLAN {i} named {n}-{i} if new'); return f'{n}-{i}'
V = {i: ensure('VLAN', 'ipam/vlans/', {'group_id': vg, 'vid': i}, {'vid': i, 'name': vname(n, i), 'group': vg, 'tenant': tn, 'status': 'active'}, keep=('name',))['id'] for n, i in sorted(vid.items(), key=lambda x: x[1])}
aes = sorted((n for n in ifs if n.startswith('ae')), key=lambda s: int(s[2:]))
svis = [n for n in ifs if n.startswith('irb.')]
I = {}
def put(n, f):
    d = ifs.get(n, {'v': set(), 'ip': []})
    b = {'device': dev[f], 'name': n, 'type': itype(n), 'enabled': not d.get('off', False), 'description': d.get('desc', ''), 'mtu': d.get('mtu'), 'mgmt_only': n == 'vme'}
    if d.get('lag') in I: b['lag'] = I[d['lag']]
    elif 'lag' in d: print('LAG NOT CONFIGURED:', n, '->', d['lag'])
    if d['v'] and ports.get(n) not in vcp:  # stacking ports carry no VLANs
        if d.get('mode') == 'trunk':
            nat = d.get('native')
            b.update(mode='tagged', untagged_vlan=V[nat] if nat in d['v'] else None, tagged_vlans=[V[x] for x in sorted(d['v']) if x != nat])
        else: b.update(mode='access', untagged_vlan=V[min(d['v'])])
    I[n] = ensure('interface', 'dcim/interfaces/', {'device_id': dev[f], 'name': n}, b)['id']
for n in aes + svis + (['vme'] if 'vme' in ifs else []): put(n, master)
for n, (f, *_) in ports.items(): put(n, f)
prim = None
l3 = {d['l3-interface']: vid[x] for x, d in vl.items() if 'l3-interface' in d and x in vid}
for n in svis + [x for x in ifs if x in I and ifs[x]['ip'] and not x.startswith('irb.')]:
    for ip in ifs[n]['ip']:
        net = str(ipaddress.ip_interface(ip).network)
        pd = {'prefix': net, 'status': 'active', 'tenant': tn, 'scope_type': 'dcim.site', 'scope_id': st}
        if n in l3: pd['vlan'] = V[l3[n]]
        ensure('prefix', 'ipam/prefixes/', {'prefix': net, 'vrf_id': 'null'}, pd)
        o = ensure('IP address', 'ipam/ip-addresses/', {'address': ip, 'vrf_id': 'null'}, {'address': ip, 'status': 'active', 'tenant': tn, 'assigned_object_type': 'dcim.interface', 'assigned_object_id': I[n]})
        if ip.split('/')[0] == a.mgmt_ip: prim = o['id']
if a.apply and prim: api('PATCH', f'dcim/devices/{dev[master]}/', {'primary_ip4': prim})
for f, nm, pn, sn, ds in parts:
    ensure('optic/power supply', 'dcim/inventory-items/', {'device_id': dev[f], 'name': nm}, {'device': dev[f], 'name': nm, 'part_id': pn, 'serial': sn, 'description': ds, 'discovered': True})

# ---- cables: only LLDP neighbors whose device and port already exist in NetBox ----
chassis = {k.lower(): v for k, v in (x.split('=', 1) for x in a.chassis)}
for l in read('lldp'):
    c = l.split()
    if len(c) != 5 or c[0] not in I: continue
    here, rport, rname = c[0], c[3], chassis.get(c[2].lower(), c[4])
    rd = api('GET', 'dcim/devices/?' + urllib.parse.urlencode({'name': rname}))['results']
    if not rd and re.fullmatch(r'[\d.]+', rname):
        rd = [x for x in api('GET', 'dcim/devices/?limit=1000')['results'] if (x.get('primary_ip4') or {}).get('address', '').split('/')[0] == rname]
    if len(rd) != 1: print('CABLE SKIPPED (neighbor not in NetBox):', here, '->', rname, rport); continue
    q = {'name': rport, **({'virtual_chassis_id': rd[0]['virtual_chassis']['id']} if rd[0].get('virtual_chassis') else {'device_id': rd[0]['id']})}
    ri = [x for x in api('GET', 'dcim/interfaces/?' + urllib.parse.urlencode(q))['results'] if x['name'] == rport]
    if len(ri) != 1: print('CABLE SKIPPED (neighbor port not found):', here, '->', rname, rport); continue
    loc = api('GET', f'dcim/interfaces/{I[here]}/') if I[here] else {}
    if loc.get('cable') or ri[0].get('cable'):
        if loc.get('cable') and ri[0].get('cable') and loc['cable']['id'] == ri[0]['cable']['id']: same['cable'] += 1
        else: print('CABLE CONFLICT (left alone):', here, '->', rname, rport)
        continue
    new['cable'] += 1; print('CABLE:', here, '->', ri[0]['device']['name'], rport)
    if a.apply:
        cd = {'a_terminations': [{'object_type': 'dcim.interface', 'object_id': I[here]}], 'b_terminations': [{'object_type': 'dcim.interface', 'object_id': ri[0]['id']}], 'status': 'connected', 'tenant': tn}
        if '-CU' in optic.get(ports.get(here), ''): cd['type'] = 'dac-passive'
        api('POST', 'dcim/cables/', cd)

# ---- report ----
print('MODE:', 'APPLIED' if a.apply else 'PREVIEW (nothing written)')
print(f'{a.name}: {model} Junos {junos}, members {members}, master {master}')
print('NEW:', dict(new)); print('UNCHANGED:', dict(same)); print('CHANGED:', *(changed or ['none']), sep='\n  ')
if all(dev.values()):
    for f, i in dev.items():
        have = {x['name'] for x in api('GET', f'dcim/interfaces/?device_id={i}&limit=1000')['results']}
        extra = have - set(I)
        if extra: print('IN NETBOX, NOT IN CONFIG:', sorted(extra))
mem = collections.defaultdict(list)
for n, d in ifs.items():
    if 'lag' in d: mem[d['lag']].append(n)
print('LAGS:'); [print(f"  {n:7} {ifs[n].get('desc','-'):22} {ifs[n].get('mode','-'):6} vlans={sorted(ifs[n]['v'])} link={link.get(n)} members={[(x, link.get(x, ('absent',))[-1]) for x in mem[n]]}") for n in aes]
print('IRB:'); [print('  ', n, ifs[n]['ip'], link.get(n)) for n in svis]
print('STANDALONE CONFIGURED:', [(n, ifs[n].get('desc'), sorted(ifs[n]['v']), link.get(n)) for n in ports if n in ifs and 'lag' not in ifs[n]])
print('CONFIGURED BUT NO OPTIC:', [n for n in ports if n in ifs and ports[n] not in optic])
print('OPTIC BUT NO CONFIG:', [(n, optic[ports[n]], link.get(n)) for n in ports if n not in ifs and ports[n] in optic])
print('PORTS TOTAL', len(ports), 'UNRESOLVED VLAN REFS', bad)