#!/usr/bin/env python3
"""Reclaim inventory scanner for the PS5 14.00 kernel decompile.

Reads:
  dump/sysent_1400.csv                 syscall -> handler
  dump/ghidra_out/functions_full.csv   call graph (entry,callers,callees)
  a directory of Ghidra decompiled .c files (one per function)

Writes:
  reclaim_candidates.json   allocation / copyin sites with syscall attribution
  reclaim_sites.csv         flat rows for quick inspection

Static only. The rows are *candidates*: a human must confirm user control,
lifetime and reclaimability.
"""
import argparse
import csv
import json
import os
import re
import sys

BASE = "ffffffff"
# Known primitive addresses (14.00, from existing audits).
ALLOCS = {
    "80460eb0": "copyin",
    "80460e00": "copyout",
    "80461530": "copyinstr",
    "80e314c0": "malloc",
    "80e31280": "malloc_aligned?",
    "80e31770": "free",
    "80644270": "uma_zalloc",
    "80644ab0": "uma_zfree",
    "80713ae0": "sooptcopyin",
    "807155b0": "soopt_mcopyin",
    "80461810": "bcopy",
}
COPIES = {"copyin", "copyinstr", "sooptcopyin", "soopt_mcopyin"}
ALLOC_KINDS = {"malloc", "malloc_aligned?", "uma_zalloc"}

CALL_RE = re.compile(r"FUN_ffffffff([0-9a-f]{8})\s*\(")
ASSIGN_RE = re.compile(r"^\s*([A-Za-z_][\w]*)\s*=\s*(.*)$")


def load_graph(path):
    funcs = {}
    for row in csv.DictReader(open(path)):
        e = row["entry"].lower()
        funcs[e] = {
            "size": int(row["size"] or 0),
            "name": row["name"],
            "callers": [x for x in row["callers"].split(";") if x],
            "callees": [x for x in row["callees"].split(";") if x],
        }
    return funcs


def load_handlers(path):
    handlers = {}
    for row in csv.DictReader(open(path)):
        h = row["handler"].lower().replace("0x", "")
        handlers.setdefault(h, []).append(row["name"])
    return handlers


def attribute_syscalls(funcs, handlers, max_depth=8):
    """func entry -> (nearest handler depth, nearest syscall names).

    A function inherits only the syscalls whose handler reaches it at the
    smallest depth. This keeps shared helpers (copyin, malloc) from being
    attributed to every syscall at once.
    """
    best = {}
    depths = {}
    for h, names in handlers.items():
        if h not in funcs:
            continue
        seen = {h}
        frontier = [h]
        for depth in range(0, max_depth + 1):
            if not frontier:
                break
            for f in frontier:
                prev = best.get(f)
                if prev is None or depth < prev[0]:
                    best[f] = (depth, set(names))
                elif depth == prev[0]:
                    best[f][1].update(names)
            nxt = []
            for f in frontier:
                for c in funcs.get(f, {}).get("callees", []):
                    c = c.lower()
                    if c in seen or c not in funcs:
                        continue
                    seen.add(c)
                    nxt.append(c)
            frontier = nxt
    attr = {}
    for f, (depth, names) in best.items():
        attr[f] = sorted(names)
        depths[f] = depth
    return attr, depths


def split_args(text):
    """Split a C argument list on top-level commas."""
    out, depth, cur = [], 0, []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return out


def parse_call(line):
    m = CALL_RE.search(line)
    if not m:
        return None
    addr = m.group(1)
    i = m.end()
    depth = 1
    while i < len(line) and depth:
        if line[i] == "(":
            depth += 1
        elif line[i] == ")":
            depth -= 1
        i += 1
    return addr, line[m.end():i - 1]


def scan(path):
    rows = []
    for fn in sorted(os.listdir(path)):
        if not fn.endswith(".c"):
            continue
        entry = fn[:-2].lower()
        text = open(os.path.join(path, fn), encoding="utf-8", errors="replace").read()
        lines = text.splitlines()
        func_sites = []
        assigns = {}
        for ln, line in enumerate(lines, 1):
            pc = parse_call(line)
            if not pc:
                continue
            addr, argtext = pc
            kind = ALLOCS.get(addr)
            if not kind:
                continue
            am = ASSIGN_RE.match(line)
            dst = am.group(1) if am else ""
            args = split_args(argtext)
            func_sites.append({
                "line": ln, "kind": kind, "addr": addr, "dst": dst,
                "args": args, "text": line.strip()[:240],
            })
            if am:
                assigns[dst] = (ln, kind, args, line.strip()[:240])
        # link allocations to copies in the same function
        for site in func_sites:
            if site["kind"] not in ALLOC_KINDS:
                continue
            alloc_line = site["line"]
            linked = []
            for other in func_sites:
                if other["kind"] not in COPIES:
                    continue
                # direct: destination is the allocation variable, or within 60 lines
                dest = other["args"][1] if other["kind"] == "sooptcopyin" and len(other["args"]) > 1 else (
                    other["args"][1] if len(other["args"]) > 1 else "")
                direct = bool(site["dst"]) and site["dst"] in dest
                near = 0 <= other["line"] - alloc_line <= 60
                if direct or near:
                    linked.append(other)
            if linked:
                rows.append({
                    "func": entry, "alloc_line": alloc_line, "alloc_kind": site["kind"],
                    "alloc_size": site["args"][0] if site["args"] else "",
                    "alloc_type": site["args"][1] if len(site["args"]) > 1 else "",
                    "alloc_flags": site["args"][2] if len(site["args"]) > 2 else "",
                    "alloc_dst": site["dst"], "alloc_text": site["text"],
                    "copies": [{
                        "line": c["line"], "kind": c["kind"],
                        "dest": c["args"][1] if len(c["args"]) > 1 else "",
                        "len": (c["args"][2] if c["kind"] in ("copyin", "copyinstr", "sooptcopyin") and len(c["args"]) > 2 else ""),
                        "text": c["text"],
                    } for c in linked[:6]],
                })
        # also record standalone copyin destinations for completeness
        for site in func_sites:
            if site["kind"] in COPIES:
                dest = site["args"][1] if len(site["args"]) > 1 else ""
                cat = "stack" if "local" in dest else ("field" if "*(long *)(param" in dest or "param_" in dest else "other")
                if cat != "stack":
                    rows.append({
                        "func": entry, "alloc_line": site["line"], "alloc_kind": "copy-only",
                        "alloc_size": "", "alloc_type": "", "alloc_flags": "",
                        "alloc_dst": dest, "alloc_text": site["text"], "dest_class": cat,
                        "copies": [{"line": site["line"], "kind": site["kind"], "dest": dest,
                                    "len": site["args"][2] if len(site["args"]) > 2 else "",
                                    "text": site["text"]}],
                    })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("decomp_dir")
    ap.add_argument("-o", "--out", default="reclaim_candidates.json")
    ap.add_argument("--graph", default="dump/ghidra_out/functions_full.csv")
    ap.add_argument("--sysent", default="dump/sysent_1400.csv")
    ap.add_argument("--csv", default="reclaim_sites.csv")
    args = ap.parse_args()

    funcs = load_graph(args.graph)
    handlers = load_handlers(args.sysent)
    attr, depths = attribute_syscalls(funcs, handlers)
    rows = scan(args.decomp_dir)
    primitives = {k for k, v in ALLOCS.items()}
    for r in rows:
        r["syscalls"] = attr.get(r["func"], [])
        r["depth"] = depths.get(r["func"], -1)
        r["func_size"] = funcs.get(r["func"], {}).get("size", 0)
        r["reachable"] = r["func"] in attr
        r["is_primitive"] = r["func"] in primitives
    rows = [r for r in rows if not r["is_primitive"]]
    rows.sort(key=lambda r: (r["depth"] if r["depth"] >= 0 else 99, r["func"], r["alloc_line"]))
    json.dump(rows, open(args.out, "w"), indent=1)
    with open(args.csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["func", "func_size", "reachable", "syscalls", "alloc_kind", "alloc_size",
                    "alloc_type", "alloc_dst", "copy_kinds", "copy_lens", "alloc_line"])
        for r in rows:
            w.writerow([r["func"], r["func_size"], r["reachable"], ";".join(r["syscalls"]),
                        r["alloc_kind"], r["alloc_size"], r["alloc_type"], r["alloc_dst"],
                        ";".join(c["kind"] for c in r["copies"]),
                        ";".join(c["len"] for c in r["copies"]), r["alloc_line"]])
    alloc_rows = [r for r in rows if r["alloc_kind"] in ALLOC_KINDS]
    print("rows", len(rows), "alloc-linked", len(alloc_rows),
          "reachable", sum(1 for r in rows if r["reachable"]))
    print("wrote", args.out, args.csv)


if __name__ == "__main__":
    main()
