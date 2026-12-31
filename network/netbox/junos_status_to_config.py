#!/usr/bin/env python3
"""Build if-config.txt and vlans-config.txt for junos_to_netbox.py from operational output, for logins that cannot read the config.
Reads terse, esi (show ethernet-switching interface), vlans, desc and mac (.txt) in the given folder."""
import re, sys, os, collections
d = sys.argv[1]; R = lambda n: open(os.path.join(d, n + '.txt'), encoding='utf-8-sig').read().splitlines()
vl, out, vo = {}, [], []
for l in R('vlans'):
    for m in re.finditer(r'default-switch\s+(\S+)\s+(\d+)', l): vl[m[1]] = int(m[2]); vo.append(f'set vlans {m[1]} vlan-id {m[2]}')
desc = {}
for l in R('desc'):
    if m := re.match(r'(\S+)\s+(?:up|down)\s+(?:up|down)\s+(.+?)\s*$', l): desc[m[1]] = m[2]
seen = collections.defaultdict(list)
for l in R('mac'):
    if m := re.search(r'((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s.*?((?:ge|xe|et)-\S+?)\.0\s', l): seen[m[2]].append(m[1])
last = None
for l in R('terse'):
    c = l.split()
    if len(c) < 3: continue
    last = c[0]
    if '.' not in last and c[1] == 'down' and re.match(r'(ge|xe|et|ae)', last): out.append(f'set interfaces {last} disable')
    if m := re.match(r'(\S+)\.0\s.*-->\s*(ae\d+)\.0', l): out.append(f'set interfaces {m[1]} ether-options 802.3ad {m[2]}')
    if m := re.match(r'irb\.(\d+)\s.*inet\s+(\d+\.\S+)', l):
        out.append(f'set interfaces irb unit {m[1]} family inet address {m[2]}'); vo += [f'set vlans {n} l3-interface irb.{m[1]}' for n, i in vl.items() if i == int(m[1])]
cur, tag = None, collections.defaultdict(list)
for l in R('esi'):
    if m := re.match(r'(\S+)\.0\s', l): cur = m[1]
    elif cur and (m := re.match(r'\s+(\S+)\s+(\d+)\s+\d+\s.*\b(tagged|untagged)\s*$', l)): tag[cur].append((m[1], int(m[2]), m[3]))
for i, v in tag.items():
    trunk = any(x[2] == 'tagged' for x in v); out.append(f"set interfaces {i} unit 0 family ethernet-switching interface-mode {'trunk' if trunk else 'access'}")
    out += [f'set interfaces {i} unit 0 family ethernet-switching vlan members {x[0]}' for x in v]
    if trunk: out += [f'set interfaces {i} native-vlan-id {x[1]}' for x in v if x[2] == 'untagged']
out += [f'set interfaces {i} description "{t}"' for i, t in desc.items()]
out += [f"set interfaces {i} description \"MAC seen: {', '.join(m[:3])}\"" for i, m in seen.items() if i not in desc]
open(os.path.join(d, 'if-config.txt'), 'w').write('\n'.join(out) + '\n'); open(os.path.join(d, 'vlans-config.txt'), 'w').write('\n'.join(vo) + '\n')
print(d, 'vlans', len(vl), 'ports with vlans', len(tag), 'lines', len(out))