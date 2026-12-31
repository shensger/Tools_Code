#!/usr/bin/env python3
"""Load racks, U positions, servers, PDUs and their switch cabling into NetBox from a pipe-delimited list.

Preview by default; writes only with --apply. Never deletes. Network gear already in NetBox is matched by
serial number and only gets a rack position. Row format:
rack|lowest U|height|brand|name|model|serial|ip|switch ip|port 1|port 2|ILO ip|ILO switch port|description
Extra lines: @link|dev A|port|type|switch ip|port   @if|dev|name|type|ip   @ipon|dev|interface   @vc|name|dev...|   @offline|dev   @role|dev|role name (an ip may carry its own /mask)
"""
import argparse, collections, json, re, ssl, sys, urllib.error, urllib.parse, urllib.request
p = argparse.ArgumentParser()
p.add_argument('--data', required=True); p.add_argument('--site', required=True); p.add_argument('--tenant', required=True)
p.add_argument('--rack-height', type=int, default=48); p.add_argument('--mask', type=int, default=24)
p.add_argument('--url', default='https://netbox.example.com'); p.add_argument('--ca', default='/opt/netbox-docker/proxy/certs/netbox.crt')
p.add_argument('--token-file', default='/root/netbox-api-token'); p.add_argument('--apply', action='store_true')
a = p.parse_args()
TOKEN = open(a.token_file).read().strip(); CTX = ssl.create_default_context(cafile=a.ca)
def api(method, path, data=None):
    if method != 'GET' and not a.apply: raise RuntimeError('write attempted in preview')
    r = urllib.request.Request(a.url + '/api/' + path, method=method, data=json.dumps(data).encode() if data is not None else None,
        headers={'Authorization': TOKEN, 'Content-Type': 'application/json', 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(r, context=CTX, timeout=60) as x: return json.loads(x.read() or b'null')
    except urllib.error.HTTPError as e: sys.exit(f'{method} {path} failed: {e.code} {e.read().decode()[:600]} DATA {data}')
def norm(v):
    if isinstance(v, dict): return v.get('id', v.get('value'))
    return v
new, changed, same, notes = collections.Counter(), [], collections.Counter(), []
def get(path, **q): return api('GET', path + '?' + urllib.parse.urlencode({**q, 'limit': 1000}))['results']
def ensure(kind, path, lookup, data, found=None):
    if found is None: found = [] if None in lookup.values() else get(path, **lookup)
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
rows, extra = [], []
for l in open(a.data, encoding='utf-8').read().splitlines():
    (extra if l.startswith('@') else rows).append(l.split('|'))
offline = {x[1] for x in extra if x[0] == '@offline'}; ipon = {x[1]: x[2] for x in extra if x[0] == '@ipon'}; roles = {x[1]: x[2] for x in extra if x[0] == '@role'}
st = get('dcim/sites/', slug=slug(a.site))[0]['id']; tn = get('tenancy/tenants/', slug=slug(a.tenant))[0]['id']
MF = {'YB': 'Yellowbrick', 'supermicro': 'Supermicro', 'raritan': 'Raritan'}
MODEL = {'QFX5200-32C': 'QFX5200-32C-32Q', 'FG-201F': 'FortiGate-201F', '1029U-TN10RT': 'SYS-1029U-TN10RT'}
def role_of(b, n, d):
    if b == 'APC': return 'PDU'
    if b == 'Fortinet': return 'Firewall'
    if b == 'Juniper': return 'Access Switch' if 'ex3400' in n else 'Core Switch'
    if b == 'YB': return 'Yellowbrick Chassis'
    for k, r in (('JBOD', 'JBOD'), ('-mgr', 'Manager Node'), ('storage-', 'Storage Server'), ('nat', 'NAT Server'), ('DNS', 'DNS Server')):
        if k in n: return r
    return 'Rack Management'
cache = {}
def once(key, fn):
    if key not in cache: cache[key] = fn()['id']
    return cache[key]
def switch(ip):
    if ('sw', ip) not in cache:
        r = [x for x in get('dcim/devices/') if (x.get('primary_ip4') or {}).get('address', '').split('/')[0] == ip]
        cache[('sw', ip)] = r[0] if len(r) == 1 else None
    return cache[('sw', ip)]
def swport(ip, port):
    d = switch(ip)
    if not d: return None
    q = {'virtual_chassis_id': d['virtual_chassis']['id']} if d.get('virtual_chassis') else {'device_id': d['id']}
    r = [x for x in get('dcim/interfaces/', name=port, **q) if x['name'] == port]
    return r[0] if len(r) == 1 else None
def addr(ip, iface, dns='', role=None, desc=''):
    full = ip if '/' in ip else f'{ip}/{a.mask}'; ex = get('ipam/ip-addresses/', address=full, vrf_id='null')
    if ex and ex[0].get('assigned_object_id') and ex[0]['assigned_object_id'] != iface:
        notes.append(f'IP CONFLICT (left alone): {full} already on {ex[0]["assigned_object"]["display"]}'); return None
    b = {'address': full, 'status': 'active', 'tenant': tn, 'assigned_object_type': 'dcim.interface', 'assigned_object_id': iface, 'description': desc}
    if role: b['role'] = role
    return ensure('IP address', 'ipam/ip-addresses/', {}, b, found=ex)['id']
def iface(dev, name, typ, **kw): return ensure('interface', 'dcim/interfaces/', {'device_id': dev, 'name': name}, {'device': dev, 'name': name, 'type': typ, **kw})['id']
def cable(i, label, r):
    loc = api('GET', f'dcim/interfaces/{i}/') if i else {}
    if loc.get('cable') or r.get('cable'):
        if loc.get('cable') and r.get('cable') and loc['cable']['id'] == r['cable']['id']: same['cable'] += 1
        else: notes.append(f'CABLE CONFLICT (left alone): {label} -> {r["device"]["name"]} {r["name"]}')
        return
    new['cable'] += 1
    if a.apply: api('POST', 'dcim/cables/', {'a_terminations': [{'object_type': 'dcim.interface', 'object_id': i}], 'b_terminations': [{'object_type': 'dcim.interface', 'object_id': r['id']}], 'status': 'connected', 'tenant': tn})
def setdev(i, **kw):
    if not a.apply or not i: return
    o = api('GET', f'dcim/devices/{i}/'); diff = {k: v for k, v in kw.items() if v and norm(o.get(k)) != v}
    if diff: api('PATCH', f'dcim/devices/{i}/', diff)

dev = {}
for rack, lo, h, brand, name, model, sn, ip, sw, p1, p2, ilo, iloport, desc in rows:
    lo, h = int(lo), int(h)
    rk = once(('rack', rack), lambda: ensure('rack', 'dcim/racks/', {'name': rack, 'site_id': st}, {'name': rack, 'site': st, 'tenant': tn, 'status': 'active', 'u_height': a.rack_height}))
    place = {'rack': rk, **({'position': lo, 'face': 'front'} if h else {})}
    ex = get('dcim/devices/', serial=sn, site_id=st) if brand in ('Juniper', 'Fortinet') and sn else []
    if ex and ex[0]['name'].lower() != name.lower():                # already documented: only place it in the rack
        ensure('device', 'dcim/devices/', {}, place, found=ex); continue
    if ex and (ex[0].get('primary_ip4') or {}).get('address', '').split('/')[0] == ip and get('dcim/interfaces/', device_id=ex[0]['id'])[5:]:
        ensure('device', 'dcim/devices/', {}, place, found=ex); continue
    mfn = MF.get(brand, brand); mf = once(('mf', mfn), lambda: ensure('manufacturer', 'dcim/manufacturers/', {'slug': slug(mfn)}, {'name': mfn, 'slug': slug(mfn)}))
    m = MODEL.get(model, model) or (f'Yellowbrick chassis {h}U' if brand == 'YB' else f'JBOD {h}U' if 'JBOD' in name else f'Server {h}U' if mfn == 'Supermicro' else f'Appliance {h}U') + ' (model not recorded)'
    ms = slug(m if brand == 'Fortinet' else f'{mfn}-{m}')
    dt = once(('dt', ms), lambda: ensure('device type', 'dcim/device-types/', {'slug': ms}, {'manufacturer': mf, 'model': m, 'slug': ms, 'u_height': h}))
    rn = roles.get(name) or role_of(brand, name, desc); ro = once(('role', rn), lambda: ensure('device role', 'dcim/device-roles/', {'slug': slug(rn)}, {'name': rn, 'slug': slug(rn)}))
    di = ensure('device', 'dcim/devices/', {'name': name, 'site_id': st}, {'name': name, 'device_type': dt, 'role': ro, 'serial': sn, 'site': st, 'tenant': tn, 'status': 'offline' if name in offline else 'active', 'description': desc, **place})['id']
    dev[name] = di; prim = oob = None
    if ilo or iloport:
        i = iface(di, 'ILO', '1000base-t', mgmt_only=True, description=f'Switch port {iloport} per rack sheet, not verified' if iloport else '')
        if ilo: oob = addr(ilo, i, desc='Management (ILO), from rack sheet')
    if brand not in ('Juniper', 'Fortinet'):
        ports = [(f'eth{n}', x, swport(sw, x)) for n, x in enumerate((p1, p2)) if x]
        for n, x, r in ports:
            if not r: notes.append(f'SWITCH PORT NOT FOUND: {name} {n} -> {sw} {x}')
        lags = {(r.get('lag') or {}).get('id') for _, _, r in ports if r}
        bond = iface(di, 'bond0', 'lag') if len(ports) == 2 and len(lags) == 1 and None not in lags else None
        ids = {'bond0': bond}
        for n, x, r in ports:
            ids[n] = iface(di, n, r['type']['value'] if r else 'other', **({'lag': bond} if bond or (not a.apply and len(lags) == 1 and None not in lags) else {}))
            if r: cable(ids[n], f'{name} {n}', r)
        if ip:
            on = ipon.get(name) or ('bond0' if len(ports) == 2 and len(lags) == 1 and None not in lags else 'eth0' if ports else None)
            if on: prim = addr(ip, ids[on])
            elif brand == 'YB': prim = addr(ip, iface(di, 'cluster', 'virtual'), role='vip', desc='Floats between the two manager nodes')
            else: prim = addr(ip, iface(di, 'eth0', 'other'))
    setdev(di, primary_ip4=prim, oob_ip=oob)
for x in extra:
    if x[0] == '@vc':
        v = ensure('virtual chassis', 'dcim/virtual-chassis/', {'name': x[1]}, {'name': x[1]})['id']
        for n, d in enumerate(x[2:]):
            if a.apply:
                setdev_o = api('GET', f'dcim/devices/{dev[d]}/')
                if norm(setdev_o['virtual_chassis']) != v: api('PATCH', f'dcim/devices/{dev[d]}/', {'virtual_chassis': v, 'vc_position': n})
        if a.apply: api('PATCH', f'dcim/virtual-chassis/{v}/', {'master': dev[x[2]]})
    elif x[0] == '@if': setdev(dev[x[1]], primary_ip4=addr(x[4], iface(dev[x[1]], x[2], x[3])))
    elif x[0] == '@link':
        r = swport(x[4], x[5])
        if r: cable(iface(dev[x[1]], x[2], x[3]), f'{x[1]} {x[2]}', r)
        else: notes.append(f'SWITCH PORT NOT FOUND: {x[1]} -> {x[4]} {x[5]}')
print('MODE:', 'APPLIED' if a.apply else 'PREVIEW (nothing written)'); print('NEW:', dict(new)); print('UNCHANGED:', dict(same))
print('CHANGED:', *(changed or ['none']), sep='\n  '); print('NOTES:', *(notes or ['none']), sep='\n  ')
