#!/usr/bin/env python3
"""Add live facts to NetBox: MAC addresses, ARP matches, BGP peer IPs, AS numbers, NAT, routed prefixes.

Preview by default; writes only with --apply. Never deletes or reassigns.
--switch NAME:PREFIX   reads PREFIX-phyhw.txt, PREFIX-arp.txt and PREFIX-lldp.txt (Junos output) for that device or stack
--facts FILE           extra lines: @mac|dev|if|mac  @label|dev|if|text  @prefix|cidr|desc  @ip|addr/len|desc|inside ip
                       @asn|number|desc|site  @server|dev|model|platform|comments
"""
import argparse, collections, json, os, re, ssl, sys, urllib.error, urllib.parse, urllib.request
p = argparse.ArgumentParser()
p.add_argument('--data', required=True); p.add_argument('--switch', action='append', default=[]); p.add_argument('--facts', action='append', default=[])
p.add_argument('--site', required=True); p.add_argument('--tenant', required=True)
p.add_argument('--url', default='https://netbox.example.com'); p.add_argument('--ca', default='/opt/netbox-docker/proxy/certs/netbox.crt')
p.add_argument('--token-file', default='/root/netbox-api-token'); p.add_argument('--apply', action='store_true')
a = p.parse_args()
TOKEN = open(a.token_file).read().strip(); CTX = ssl.create_default_context(cafile=a.ca)
def api(method, path, data=None):
    if method != 'GET' and not a.apply: raise RuntimeError('write attempted in preview')
    r = urllib.request.Request(path if path.startswith('http') else a.url + '/api/' + path, method=method, data=json.dumps(data).encode() if data is not None else None,
        headers={'Authorization': TOKEN, 'Content-Type': 'application/json', 'Accept': 'application/json'})
    try:
        with urllib.request.urlopen(r, context=CTX, timeout=120) as x: return json.loads(x.read() or b'null')
    except urllib.error.HTTPError as e: sys.exit(f'{method} {path} failed: {e.code} {e.read().decode()[:600]}')
def allof(path):
    o, u = [], a.url + '/api/' + path + ('&' if '?' in path else '?') + 'limit=500'
    while u: j = api('GET', u); o += j['results']; u = j['next']
    return o
def lines(f):
    f = os.path.join(a.data, f); return open(f, encoding='utf-8-sig', errors='replace').read().splitlines() if os.path.exists(f) else []
slug = lambda s: re.sub(r'[^a-z0-9]+', '-', s.lower()).strip('-')
MAC = r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}'
new, same, changed, notes = collections.Counter(), collections.Counter(), [], []
st = api('GET', f'dcim/sites/?slug={slug(a.site)}')['results'][0]; tn = api('GET', f'tenancy/tenants/?slug={slug(a.tenant)}')['results'][0]['id']
devs = {d['name']: d for d in allof('dcim/devices/')}; ifs = allof('dcim/interfaces/'); ips = allof('ipam/ip-addresses/')
by = {(i['device']['name'], i['name']): i for i in ifs}; byid = {i['id']: i for i in ifs}
stack = collections.defaultdict(list)
for d in devs.values(): stack[(d['virtual_chassis'] or {}).get('name') or d['name']].append(d['name'])
want = {}
def mac(i, m, why):
    if not i: return
    if i['id'] in want and want[i['id']][0] != m: notes.append(f"TWO MACS for {i['device']['name']} {i['name']}: {want[i['id']][0]} ({want[i['id']][1]}), {m} ({why}); kept the first"); return
    want[i['id']] = (m, why)
facts = [l.split('|') for f in a.facts for l in lines(f) if l.startswith('@')]
for x in facts:
    if x[0] == '@mac':
        if (x[1], x[2]) not in by: notes.append(f'NO SUCH INTERFACE: {x[1]} {x[2]}')
        mac(by.get((x[1], x[2])), x[3], 'device')
arp = {}
for sw in a.switch:
    name, pre = sw.split(':'); cur = None
    port = {n: by[(m, n)] for m in stack[name] for (dn, n) in list(by) if dn == m}
    for l in lines(pre + '-phyhw.txt'):
        if m := re.match(r'Physical interface: ([^,]+),', l.strip()): cur = m[1]
        elif cur and (m := re.search(rf'Hardware address: ({MAC})', l)):
            tgt = port.get(cur) if cur != 'irb' else next((i for n, i in port.items() if n.startswith('irb.') and any(q['assigned_object_id'] == i['id'] and (devs[i['device']['name']]['primary_ip4'] or {}).get('id') == q['id'] for q in ips if q['assigned_object_type'] == 'dcim.interface')), None)
            mac(tgt, m[1], 'device'); cur = None
    for l in lines(pre + '-arp.txt'):
        if m := re.match(rf'\s*({MAC})\s+([\d.]+)\s', l): arp.setdefault(m[2], m[1])
    for l in lines(pre + '-lldp.txt'):
        c = l.split()
        if len(c) >= 4 and re.fullmatch(MAC, c[3]) and c[0] in port and port[c[0]].get('link_peers'): mac(byid.get(port[c[0]]['link_peers'][0]['id']), c[3], 'LLDP')
for q in ips:
    if q['vrf'] or q['assigned_object_type'] != 'dcim.interface' or (q['role'] or {}).get('value') == 'vip': continue
    i = byid[q['assigned_object_id']]; h = q['address'].split('/')[0]
    if h in arp and i['id'] not in want and devs[i['device']['name']]['role']['name'] not in ('Firewall',): mac(i, arp[h], 'ARP')
todo = []
for iid, (m, why) in want.items():
    i = byid[iid]; have = ((i.get('primary_mac_address') or {}).get('mac_address') or '').lower()
    if have == m: same['MAC address'] += 1; continue
    if have: changed.append(f"{i['device']['name']} {i['name']}: MAC {have} -> {m}")
    new['MAC address (' + why + ')'] += 1; todo.append((iid, m, why))
if a.apply:
    for n in range(0, len(todo), 100):
        part = todo[n:n + 100]
        made = api('POST', 'dcim/mac-addresses/', [{'mac_address': m, 'assigned_object_type': 'dcim.interface', 'assigned_object_id': i, 'description': {'device': 'Read from the device', 'ARP': 'Seen in the switch ARP table', 'LLDP': 'Reported by LLDP'}[w]} for i, m, w in part])
        api('PATCH', 'dcim/interfaces/', [{'id': x['assigned_object_id'], 'primary_mac_address': x['id']} for x in made])
def ensure(kind, path, found, data, keep=()):
    if not found:
        new[kind] += 1; return api('POST', path, data) if a.apply else {'id': None}
    o = found; val = lambda v: (v.get('id', v.get('value')) if isinstance(v, dict) else v)
    diff = {k: v for k, v in data.items() if k not in keep and val(o.get(k)) != v}
    if diff:
        changed.append(f"{kind} {o.get('display')}: " + ', '.join(f'{k}: {val(o.get(k))!r} -> {v!r}' for k, v in diff.items()))
        if a.apply: o = api('PATCH', f"{path}{o['id']}/", diff)
    else: same[kind] += 1
    return o
one = lambda path: (api('GET', path)['results'] or [None])[0]
glob = {q['address'].split('/')[0]: q for q in ips if not q['vrf']}
siteasn = []
for x in facts:
    if x[0] == '@label':
        i = by[(x[1], x[2])]; ensure('interface label', 'dcim/interfaces/', i, {'label': x[3]})
    elif x[0] == '@prefix': ensure('prefix', 'ipam/prefixes/', one('ipam/prefixes/?' + urllib.parse.urlencode({'prefix': x[1], 'vrf_id': 'null'})), {'prefix': x[1], 'status': 'active', 'tenant': tn, 'description': x[2]})
    elif x[0] == '@ip':
        h = x[1].split('/')[0]
        if h in glob and glob[h]['assigned_object_id']: notes.append(f'IP CONFLICT (left alone): {h} is on {glob[h]["assigned_object"]["display"]}'); continue
        b = {'address': x[1], 'status': 'active', 'tenant': tn, 'description': x[2]}
        if x[3]:
            if x[3] in glob: b['nat_inside'] = glob[x[3]]['id']
            else: notes.append(f'NAT inside address not in NetBox: {x[3]}')
        ensure('NAT address' if x[3] else 'neighbor IP', 'ipam/ip-addresses/', glob.get(h), b)
    elif x[0] == '@asn':
        n = int(x[1]); priv = 64512 <= n <= 65534 or 4200000000 <= n <= 4294967294; rn = 'Private (RFC 6996)' if priv else 'ARIN'
        r = one(f'ipam/rirs/?slug={slug(rn)}') or ensure('RIR', 'ipam/rirs/', None, {'name': rn, 'slug': slug(rn), 'is_private': priv})
        o = ensure('AS number', 'ipam/asns/', one(f'ipam/asns/?asn={n}'), {'asn': n, 'rir': r['id'], 'tenant': tn, 'description': x[2]})
        if x[3] == 'site': siteasn.append(o['id'])
    elif x[0] == '@server':
        d = devs[x[1]]; mf = d['device_type']['manufacturer']['id']; h = api('GET', f"dcim/device-types/{d['device_type']['id']}/")['u_height']; s = slug('supermicro-' + x[2])
        t = ensure('device type', 'dcim/device-types/', one(f'dcim/device-types/?slug={s}'), {'manufacturer': mf, 'model': x[2], 'slug': s, 'u_height': h})
        pf = ensure('platform', 'dcim/platforms/', one(f'dcim/platforms/?slug={slug(x[3])}'), {'name': x[3], 'slug': slug(x[3])})
        ensure('device', 'dcim/devices/', d, {'device_type': t['id'], 'platform': pf['id'], 'comments': x[4]})
have = sorted(y['id'] for y in st.get('asns') or [])
if None not in siteasn and set(siteasn) - set(have) and a.apply: api('PATCH', f"dcim/sites/{st['id']}/", {'asns': sorted(set(have) | set(siteasn))})
print('MODE:', 'APPLIED' if a.apply else 'PREVIEW (nothing written)'); print('NEW:', dict(new)); print('UNCHANGED:', dict(same))
print('CHANGED:', *(changed or ['none']), sep='\n  '); print('NOTES:', *(notes or ['none']), sep='\n  ')
nomac = [d['name'] for d in devs.values() if d['role']['name'] in ('Manager Node', 'Storage Server', 'NAT Server', 'DNS Server') and not any(byid[i]['device']['name'] == d['name'] for i in want)]
print('SERVERS WITH NO MAC FOUND:', nomac)