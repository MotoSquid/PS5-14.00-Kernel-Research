#!/usr/bin/env python3
"""Offline syscall-reachability scan from dump/ghidra_out/functions_full.csv.

BFS each sysent handler through the exported call graph and report functions
that call the user-memory/allocator helpers. Mirrors ghidra_syscall_reach.py but
needs no Ghidra run.

Usage: python3 tools/analyze_reach.py [functions_full.csv] [sysent.csv]
"""
import csv
import sys
from collections import defaultdict, deque

FUNCS = sys.argv[1] if len(sys.argv) > 1 else 'dump/ghidra_out/functions_full.csv'
SYSENT = sys.argv[2] if len(sys.argv) > 2 else 'dump/sysent_1400.csv'
OUT = 'dump/ghidra_out/syscall_reach_offline.csv'
DEPTH = 3

HELPERS = {
    'ffffffff80460eb0': 'copyin',
    'ffffffff80460e00': 'copyout',
    'ffffffff80461530': 'copyinstr',
    'ffffffff80e314c0': 'malloc',
    'ffffffff80461810': 'bcopy',
    'ffffffff80460ce0': 'memcpy',
    'ffffffff80460c20': 'memset',
    'ffffffff80644270': 'uma_zalloc',
}

funcs = {}
callees = {}
names = {}
with open(FUNCS, newline='') as f:
    for row in csv.DictReader(f):
        entry = row['entry'].strip().lower()
        if not entry:
            continue
        funcs[entry] = int(row['size'] or 0)
        names[entry] = row['name']
        callees[entry] = [x.strip().lower() for x in (row['callees'] or '').split(';') if x.strip()]

syscalls = []
with open(SYSENT) as f:
    for line in f:
        p = line.strip().split(',')
        if len(p) < 7 or p[0] == 'num':
            continue
        try:
            handler = p[5][2:].lower()
        except Exception:
            continue
        if handler and handler in funcs:
            syscalls.append((int(p[0]), p[3], handler))

print(f'functions={len(funcs)} syscalls_with_resolved_handler={len(syscalls)}')
rows = ['num,name,handler,depth,function,size,helper_calls']
by_name = defaultdict(int)
for num, name, handler in syscalls:
    seen = set()
    q = deque([(handler, 0)])
    while q:
        entry, depth = q.popleft()
        if entry in seen:
            continue
        seen.add(entry)
        hs = [HELPERS[c] for c in callees.get(entry, []) if c in HELPERS]
        if hs:
            rows.append('%d,%s,0x%s,%d,%s,%d,%s' % (
                num, name, handler, depth, entry, funcs.get(entry, 0), ';'.join(hs)))
            by_name[name] += 1
        if depth < DEPTH:
            for c in callees.get(entry, []):
                if c not in seen:
                    q.append((c, depth + 1))

with open(OUT, 'w', newline='') as f:
    f.write('\n'.join(rows) + '\n')
print(f'wrote {OUT} rows={len(rows)-1}')
print('\ntop syscalls by helper-calling reachable functions:')
for name, count in sorted(by_name.items(), key=lambda x: -x[1])[:30]:
    print(f'  {count:3} {name}')
print('\nfunctions calling copyin and malloc/uma_zalloc:')
seen = set()
for r in rows[1:]:
    p = r.split(',')
    hs = set(p[6].split(';'))
    if 'copyin' in hs and ('malloc' in hs or 'uma_zalloc' in hs):
        key = (p[1], p[4])
        if key in seen:
            continue
        seen.add(key)
        print(f'  {p[1]:28} {p[4]} depth={p[3]} size={p[5]} {p[6]}')
