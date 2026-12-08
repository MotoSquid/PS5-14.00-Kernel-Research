#!/usr/bin/env python3
"""Merge reclaim-inventory work packets into the research report.

Reads research/reclaim_work/{part*_out.json,zones_out.json,known_reclaims.json}
and writes research/reclaim_inventory.{md,csv,json}.

Tolerant of missing/partial fields: the subagent packets are prose-assisted, so
normalisation is deliberately loose. Rows are candidates, not proof.
"""
import argparse
import csv
import glob
import json
import os
import re
import sys

BUCKETS = [8, 16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
           448, 512, 640, 768, 896, 1024, 1280, 1536, 1792, 2048, 2560, 3072,
           3584, 4096]


def bucket(size):
    try:
        n = int(str(size), 0)
    except Exception:
        return None
    if n <= 0:
        return None
    for b in BUCKETS:
        if n <= b:
            return b
    return None


def bucket_of(row):
    """Best-effort malloc bucket from a subagent row."""
    for field in ("size_class", "alloc_size", "copy_max"):
        s = str(row.get(field) or "")
        m = re.search(r"bucket\s+0x([0-9a-f]+)", s, re.I)
        if m:
            return "0x%x" % int(m.group(1), 16)
    sc = str(row.get("size_class") or "")
    al = str(row.get("alloc_size") or "")
    if "bucket" not in sc.lower() and (".." in sc or "variable" in sc.lower()
                                      or any(x in al for x in ("*", "<<", "+", "count", "iovcnt"))):
        return "variable"
    for field in ("size_class", "alloc_size"):
        s = str(row.get(field) or "")
        m = re.search(r"0x([0-9a-f]+)", s, re.I)
        if m:
            b = bucket(int(m.group(1), 16))
            if b:
                return "0x%x" % b
        m = re.search(r"\b(\d{1,7})\b", s)
        if m:
            b = bucket(int(m.group(1)))
            if b:
                return "0x%x" % b
    return ""


def buckets_of(row):
    """All malloc buckets a row's size expression can plausibly hit."""
    out = []
    b = bucket_of(row)
    if b and b != "variable":
        out.append(b)
    text = " ".join(str(row.get(k) or "") for k in ("size_class", "alloc_size", "copy_max", "notes"))
    for m in re.finditer(r"0x([0-9a-f]+)\s*(?:\.\.|[-–])\s*0x([0-9a-f]+)", text, re.I):
        lo, hi = sorted((int(m.group(1), 16), int(m.group(2), 16)))
        for x in BUCKETS:
            if lo <= x <= hi:
                out.append("0x%x" % x)
    for m in re.finditer(r"\b(\d+)\s*(?:->|→)\s*0x([0-9a-f]+)", text, re.I):
        bb = bucket(int(m.group(2), 16))
        if bb:
            out.append("0x%x" % bb)
    names = ",".join(row.get("reachable_from") or row.get("syscalls") or []).lower()
    if ("poll" in names or "select" in names) and ("nfds" in text or "fdset" in text):
        out = [x for x in out if int(x, 16) >= 0x140]
    if "ioctl" in names and ("ioc_size" in text.lower() or "ioctl" in text.lower()):
        out = [x for x in out if int(x, 16) >= 0xa0]
    seen, res = set(), []
    for x in out:
        if x not in seen:
            seen.add(x)
            res.append(x)
    return res


def hexs(v):
    if v is None:
        return ""
    s = str(v)
    if s.startswith("0x"):
        return s
    try:
        return hex(int(s, 0))
    except Exception:
        return s


def norm(row):
    r = dict(row)
    r.setdefault("user_control", "unknown")
    r.setdefault("confidence", "low")
    r.setdefault("persistent", "unknown")
    r.setdefault("alloc_kind", "other")
    r.setdefault("alloc_size", "")
    r.setdefault("copy_kind", "none")
    r.setdefault("copy_len", "")
    r.setdefault("copy_max", "")
    r.setdefault("size_class", "")
    if isinstance(r.get("gates"), str):
        r["gates"] = [r["gates"]]
    if isinstance(r.get("overlap"), str):
        r["overlap"] = [r["overlap"]]
    if isinstance(r.get("reachable_from"), str):
        r["reachable_from"] = [r["reachable_from"]]
    if not r.get("reachable_from"):
        r["reachable_from"] = r.get("syscalls", []) or []
    if not r.get("size_class"):
        b = bucket(r.get("alloc_size"))
        r["size_class"] = ("0x%x" % b) if b else str(r.get("alloc_size") or "")
    r["size_class_raw"] = str(r.get("size_class") or "")
    r["bucket"] = bucket_of(r)
    r["buckets"] = buckets_of(r)
    p = str(r.get("persistent") or "").lower()
    r["live"] = "persistent" if any(x in p for x in
                                    ("object-lifetime", "until-close", "until-unlink",
                                     "until-delete", "until")) else "transient"
    if not r.get("func"):
        r["func"] = r.get("function", "")
    if not r.get("site_line"):
        r["site_line"] = r.get("line", r.get("alloc_line", ""))
    return r


def load_json(path):
    try:
        return json.load(open(path))
    except Exception:
        return None


def collect(workdir):
    rows = []
    seen = set()
    for path in sorted(glob.glob(os.path.join(workdir, "part*_out.json"))):
        data = load_json(path)
        if not data:
            continue
        if isinstance(data, dict):
            data = data.get("rows") or data.get("findings") or []
        for raw in data:
            if not isinstance(raw, dict):
                continue
            r = norm(raw)
            key = (r.get("func"), str(r.get("site_line")), str(r.get("alloc_size")),
                   str(r.get("copy_kind")), str(r.get("copy_len")))
            if key in seen:
                continue
            seen.add(key)
            r["_source"] = os.path.basename(path)
            rows.append(r)
    zones = load_json(os.path.join(workdir, "zones_out.json")) or {}
    known = load_json(os.path.join(workdir, "known_reclaims.json")) or []
    if isinstance(known, dict):
        known = known.get("known_reclaims") or known.get("rows") or []
    return rows, zones, known


def md_table(headers, rows):
    out = ["| " + " | ".join(headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        out.append("| " + " | ".join(str(x).replace("|", "\\|").replace("\n", " ")
                                     for x in row) + " |")
    return "\n".join(out)


def zone_ranges(zones):
    out = []
    for b in (zones or {}).get("buckets") or []:
        if not isinstance(b, dict) or b.get("zone") is None:
            continue
        try:
            z = int(b["zone"])
        except (TypeError, ValueError):
            continue
        out.append((z, int(b.get("request_min", 0)),
                    int(b.get("request_max", z - 2))))
    return sorted(out)


def zone_for_size(n, ranges):
    for z, lo, hi in ranges:
        if n <= hi:
            return z
    return None


def attach_zones(rows, ranges):
    if not ranges:
        return
    for r in rows:
        zs = []
        text = " ".join(str(r.get(k) or "") for k in ("alloc_size", "size_class", "copy_max", "notes"))
        for m in re.finditer(r"(0x[0-9a-f]+|\d+)\s*(?:\.\.|[-–])\s*(0x[0-9a-f]+|\d+)", text, re.I):
            lo, hi = sorted((int(m.group(1), 0), int(m.group(2), 0)))
            for z, zlo, zhi in ranges:
                if lo <= zhi and hi >= zlo:
                    zs.append(z)
        for m in re.finditer(r"\b0x([0-9a-f]+)\b", str(r.get("alloc_size") or ""), re.I):
            z = zone_for_size(int(m.group(1), 16), ranges)
            if z:
                zs.append(z)
        if not zs:
            b = r.get("bucket")
            if b and b != "variable":
                z = zone_for_size(int(b, 16), ranges)
                if z:
                    zs.append(z)
        # Explicit multi-count rows whose size is an expression, not a literal.
        if "aio_submit_cmd" in ",".join(r.get("reachable_from") or []).lower():
            zs.extend([64, 128, 128, 256, 512])  # count 1,2,3,4,8
            r["notes"] = (str(r.get("notes") or "") +
                          " Zone model: count 2 (80 B) and count 3 (120 B) are zone 128; "
                          "count 4 (160 B) is zone 256; count 8 (320 B) is zone 512.")
        seen, out = set(), []
        for z in zs:
            if z not in seen:
                seen.add(z)
                out.append(z)
        out.sort()
        r["zones"] = out
        r["zone"] = out[0] if out else None


def render(rows, zones, known, out_md, out_csv, out_json):
    ranges = zone_ranges(zones)
    attach_zones(rows, ranges)
    real = [r for r in rows if str(r.get("user_control", "")).lower() in ("yes", "partial", "true")]
    fp = [r for r in rows if str(r.get("user_control", "")).lower() in ("false-positive", "no", "false")]
    unknown = [r for r in rows if r not in real and r not in fp]

    def sort_key(r):
        m = re.match(r"0x([0-9a-f]+)", str(r.get("size_class")), re.I)
        return (int(m.group(1), 16) if m else 1 << 30, str(r.get("reachable_from")), str(r.get("func")))

    real.sort(key=sort_key)
    fp.sort(key=sort_key)

    # size-class index
    classes = {}
    for r in real:
        classes.setdefault(str(r.get("bucket") or "variable"), []).append(r)
    zone_objects = zones.get("objects") or []
    zone_by_size = {}
    for o in zone_objects:
        if not isinstance(o, dict):
            continue
        b = o.get("size") or o.get("size_class")
        bb = bucket(b)
        if bb:
            zone_by_size.setdefault("0x%x" % bb, []).append(o.get("name") or o.get("object") or "?")

    lines = []
    lines.append("# Kernel reclaim inventory — PS5 14.00")
    lines.append("")
    lines.append("Status: generated from the 2026-12-02 Ghidra decompile of "
                 "`dump/kernel_1400/kernel_1400.elf` (3,479 reachable functions), "
                 "`dump/sysent_1400.csv`, and the existing lifetime/UAF audits. "
                 "Local-only; nothing here is committed or published.")
    lines.append("")
    lines.append("**This is a candidate inventory, not proof.** Each row still needs "
                 "the decomp line and, where relevant, a hardware check.")
    lines.append("")
    lines.append("## How to use it")
    lines.append("")
    lines.append("- `research/reclaim_inventory.csv` — flat table for filters/pivots.")
    lines.append("- `research/reclaim_inventory.json` — same rows with notes/evidence.")
    lines.append("- Query by **kmem zone**: `python3 tools/reclaim_query.py --zone 128` "
                 "(use the zone, not the request size; `--size 0x58` means the request size).")
    lines.append("- Query by syscall: `--syscall bind`; by overlap: `--overlap aio`.")
    lines.append("- A row is only useful as a reclaim if `user_control` is yes/partial, "
                 "`persistent` is object-lifetime/until-close/unlink, and the allocation "
                 "size matches the freed object's zone/bucket.")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("- Candidate rows: **%d** (%d real/partial, %d false positives, %d unresolved)."
                 % (len(rows), len(real), len(fp), len(unknown)))
    zone_set = sorted({z for r in real for z in (r.get("zones") or [])})
    lines.append("- User-reclaimable **kmem zones** found: **%s**."
                 % ", ".join("zone %d" % z for z in zone_set))
    lines.append("- Known reclaims from prior reports: **%d**." % len(known))
    lines.append("")
    lines.append("## Key findings")
    lines.append("")
    lines.append("1. **The asymmetry is real: ungated allocations are transient, persistent "
                 "ones are gated.** Every ungated user-controlled allocation we can reach "
                 "is freed inside its syscall (or held only by blocking it). The persistent "
                 "ones are `cap_check(0x2ab)` (mount/unmount), cred bit 62/authid "
                 "(mdbg/budget/apr_ctrl), devkit boot mode (workspace/utrace), or only 0x20 "
                 "name buffers (evf/osem/namedobj).")
    lines.append("2. **The real malloc zones are powers of two, and the boundaries are "
                 "`zone-2`.** 16/32/64/128/256/512/1024/2048/… accept requests "
                 "0–14/15–30/31–62/63–126/127–254/255–510/511–1022/1023–2046/… . "
                 "**Exact powers of two move up one zone** (0x20→64, 0x40→128, 0x80→256, "
                 "0x100→512, 0x400→2048).")
    lines.append("3. **This is a major correction to the previous reclaim reasoning.** "
                 "AIO `qe`/`reqhdr` (0x58), evf (0x58), osem (0x60), budget (0x48) and the "
                 "EVFILT -15 hook (0x68) all live in **zone 128 (requests 63–126)**. A "
                 "**128-byte IP_MSFILTER / bind payload lands in zone 256**, not zone 128. "
                 "The earlier 128-byte reclaim attempts could never land in the hook/qe "
                 "zone — the EVFILT and Prolapse reclaim tests were confounded by the "
                 "wrong size class. Use **120 bytes** (or 96/112) for zone 128.")
    lines.append("4. **Zone-128 sprays that work:** `bind`/`connectat` namelen 63–126; "
                 "`readv`/`writev`/`sendmsg`/`recvmsg` iovcnt 4–7 (64/80/96/112); "
                 "`apr_resolve` count 8–15 (appid-gated); **`aio_submit_cmd` count=2 (80) "
                 "or count=3 (120) — persistent, object-lifetime**; IPv6 option 120 "
                 "(EPERM). `ioctl` and `poll` **cannot** hit zone 128 (heap minimums 129 "
                 "and 264 → zone 256/512).")
    lines.append("5. **Transient is not automatically useless.** FreeBSD does not zero on "
                 "free; a spray that allocates, copies, and frees still leaves attacker "
                 "bytes in the freed slot. A blocking `connect`/`poll`/`recvmsg`/`ioctl` "
                 "can hold the buffer live across the UAF window.")
    lines.append("6. **What is still missing:** a *persistent* zone-128 object that is "
                 "ungated. `aio_submit_cmd` count=2/3 is the closest (persistent and "
                 "reachable, app-ctx checks only); it should be tested as the qe/hook "
                 "reclaim before concluding those lanes are dead.")
    lines.append("")
    lines.append("## How a reclaim works (read this first)")
    lines.append("")
    lines.append("There are two different questions and they are often conflated:")
    lines.append("")
    lines.append("1. **Content control.** A user-controlled allocation that lands in the "
                 "freed object's slot leaves attacker bytes there. FreeBSD `malloc`/UMA "
                 "do not zero on free, so even a *transient* buffer is useful: allocate, "
                 "copyin, free, and the stale pointer reads your bytes as long as nothing "
                 "reuses the chunk first. This is the common UAF-reclaim shape.")
    lines.append("2. **Liveness across the window.** A persistent allocation (object "
                 "lifetime / until close) is more reliable when the UAF use happens later "
                 "or on another thread, because the chunk cannot be reused underneath it.")
    lines.append("")
    lines.append("A transient spray can also be *held open* by blocking in the syscall "
                 "after its copyin (`connect` to a blackhole, `poll`, blocking "
                 "`recvmsg`/`sendmsg`, a blocking driver `ioctl`). That converts it into a "
                 "window-holding spray without needing a persistent object. The "
                 "`persistent` column is therefore a hint, not a verdict.")
    lines.append("")
    lines.append("## Best current primitives (curated, verified against decomp)")
    lines.append("")
    lines.append(md_table(["syscall", "request range", "kmem zone(s)", "persistence", "gate", "note"], [
        ["`bind` / `bindat` / `connect` / `connectat`", "2..0xff", "16..256; **63..126 → zone 128**, 127..254 → 256", "transient", "none for AF_INET (AF_UNIX path blocked)", "`getsockaddr` mallocs `namelen` then `copyin`s the sockaddr; freed after the protocol call. A **120-byte** namelen is the zone-128 spray."],
        ["`readv`/`writev`/`preadv`/`pwritev`/`sendmsg`/`recvmsg`", "iovcnt*16 (`copyiniov`) or iovcnt*16+0x30", "16..0x4000; iovcnt 4–7 (64/80/96/112) → **zone 128**", "transient", "`iovcnt <= 0x400` only", "iovcnt 6 = 96 bytes (zone 128); iovcnt 8 = 128 → zone 256."],
        ["`ioctl`", "`_IOC_SIZE` 0x81..0x1fff", "**256 and above** (≤0x80 uses a stack buffer; 129–254 → zone 256)", "transient", "none", "Best arbitrary-size spray, but **cannot hit zone 128**."],
        ["`poll` / `ppoll`", "nfds*8", "**512 and above** (heap only nfds ≥ 0x21; 33 → 264 → zone 512)", "transient", "nfds ≤ 0x400", "Cannot hit zone 128; useful for zone 512/2048."],
        ["`apr_resolve`", "count*8, count ≤0x400", "16..0x2000; count 8–15 → **zone 128**", "transient", "appid <= 0xfff or == 0x10300", "Exact zone-128 spray, but the appid gate likely rejects a normal WebContent app."],
        ["`aio_submit_cmd`", "count*0x28, count <0x81", "count 2=80, 3=120 → **zone 128**; 4=160 → 256; 8=320 → 512", "object-lifetime", "app ctx/appid checks", "**Persistent zone-128 spray**; the best candidate for qe/hook reclaim."],
        ["`evf_create` / `osem_create` / `namedobj_create`", "0x20", "zone 64 (31–62)", "object-lifetime / until-close", "flags/name checks only", "Persistent 0x1f-char name."],
        ["`kqueueex`", "0x128", "zone 512 (255–510)", "until-close", "none", "Persistent; allocates the kqueue object itself."],
        ["`open` / `openintr`", "path ≤0x404", "zone 2048 (1023–2046)", "until-close", "none", "Persistent path buffer in the file object; no known zone-2048 UAF object yet."],
    ]))
    lines.append("")
    lines.append("## Reclaim recipes by target (fast lookup)")
    lines.append("")
    lines.append("Use these with a real UAF object size. Pick the smallest ungated "
                 "primitive; prefer a persistent one, otherwise hold a transient one open.")
    lines.append("")
    lines.append(md_table(["target", "request / kmem zone", "reclaim primitives (verified)"], [
        ["AIO `qe`/`reqhdr`, evf, osem, budget, EVFILT -15 hook", "63–126 → **zone 128**", "`bind`/`connectat` namelen 63–126 (e.g. 120); `readv`/`writev`/`sendmsg`/`recvmsg` iovcnt 4–7 (64/80/96/112); `apr_resolve` count 8–15 (appid-gated); **`aio_submit_cmd` count=2 (80) or 3 (120), persistent**; IPv6 option 120 (EPERM); `mount` 0x58 (cap). **A 128-byte IP_MSFILTER/bind is zone 256 and does not reclaim these.**"],
        ["kqueue object", "0x128 (296) → **zone 512**", "`kqueueex` itself (0x128, until close); `aio_submit_cmd` count=8 (320); `ioctl` request 255–510; `poll` nfds 32–63"],
        ["evf/osem/namedobj name", "0x20 (32) → **zone 64**", "`evf_create`, `osem_create`, `namedobj_create` (persistent, 0x1f chars)"],
        ["namedobj record", "0x18 (24) → **zone 32**", "`namedobj_create` (persistent; no user copy into +0x10)"],
        ["path/name buffers", "0x400 (1024) → **zone 2048**", "`shm_open`/`shm_unlink`/`physhm_*`/`ksem_*` names (prefix-gated); `open` (0x500 persistent); `symlink`/`readlink` (UMA namei, not malloc)"],
        ["ip6_pktopts / mdbg ctx", "0xd0 (208) → **zone 256**", "IPv6 option SET is EPERM; mdbg is cred-bit-62 gated"],
    ]))
    lines.append("")
    lines.append("## Next experiments (in priority order)")
    lines.append("")
    lines.append("1. **Re-test the EVFILT -15 reclaim with a 120-byte payload.** Prior attempts "
                 "used 128-byte `IP_MSFILTER`/`bind`, which is zone 256; the hook is zone 128. "
                 "Keep the timing/sweep logic, change the payload to `bind(namelen=120)` or a "
                 "120-byte IPv6 option, and re-run the deadbeef canary.")
    lines.append("2. **Re-test AIO `qe` reclaim with a 120-byte payload.** Same confound: "
                 "`qe` is 0x58 (zone 128); 128-byte sprays are zone 256. Use bind/iov/aio_submit "
                 "count=3.")
    lines.append("3. **Validate `aio_submit_cmd` count=3 as a persistent zone-128 spray.** "
                 "It is object-lifetime and reachable; if a freed `qe`/hook slot can be held by "
                 "the AIO descriptor array, this is the deterministic reclaim the lanes lacked.")
    lines.append("4. **Use zone 256/512 primitives where appropriate:** `ioctl` (zone 256+), "
                 "`poll` (zone 512+), `kqueueex` (zone 512), `open` (zone 2048). Do not use them "
                 "for zone-128 targets.")
    lines.append("5. **Confirm the zone table on retail.** The dump is pre-release `r229834`; "
                 "the `zone-2` boundary is the single most load-bearing static fact here.")
    lines.append("")
    lines.append("## Reclaim candidates")
    lines.append("")
    if real:
        table = []
        for r in real:
            table.append([
                ", ".join(r.get("reachable_from") or [])[:80] or "?",
                r.get("alloc_kind", ""),
                r.get("alloc_size", ""),
                ("z" + ",".join(str(z) for z in r.get("zones") or [])) if r.get("zones") else (r.get("bucket") or r.get("size_class_raw", "")),
                "%s(%s)" % (r.get("copy_kind", ""), r.get("copy_len", "")),
                r.get("copy_max", ""),
                r.get("persistent", "") + ("/" + r.get("live", "") if r.get("live") else ""),
                "; ".join(r.get("gates") or [])[:60],
                "; ".join(r.get("overlap") or [])[:60],
                r.get("confidence", ""),
                "%s:%s" % (r.get("func", ""), r.get("site_line", "")),
            ])
        lines.append(md_table(["syscalls", "alloc", "size", "kmem zone(s)", "copy", "max",
                               "persistence", "gates", "overlap", "conf", "site"], table))
    else:
        lines.append("_No real candidates were produced yet._")
    lines.append("")
    lines.append("## Size-class index")
    lines.append("")
    for cls in sorted(classes, key=lambda s: (int(re.match(r"0x([0-9a-f]+)", s, re.I).group(1), 16)
                                              if re.match(r"0x([0-9a-f]+)", s, re.I) else 1 << 30)):
        names = zone_by_size.get(cls, [])
        lines.append("- **%s** — reclaims: %s%s" % (
            cls,
            "; ".join(sorted({", ".join(r.get("reachable_from") or []) or r.get("func", "")
                              for r in classes[cls]})),
            ("; known objects: " + ", ".join(sorted(set(names)))) if names else ""))
    lines.append("")
    if known:
        cov = sum(1 for k in known if isinstance(k, dict) and k.get("scanner_covered"))
        lines.append("## Known reclaims from prior audits")
        lines.append("")
        genuine = sum(1 for k in known if isinstance(k, dict)
                      and str(k.get("user_control", "")).lower() in ("yes", "partial"))
        lines.append("**%d catalogued / %d genuine user-controlled**; the scanner covers "
                     "**%d** of them. Misses are mostly helper-mediated copies (`bcopy` "
                     "after a copyin helper), persistent option buffers, or functions "
                     "outside the decompile set." % (len(known), genuine, cov))
        lines.append("")
        table = []
        for k in known:
            if not isinstance(k, dict):
                continue
            table.append([
                ", ".join(k.get("reachable_from") or [])[:60] or str(k.get("handler") or ""),
                str(k.get("alloc_kind") or "") + "/" + str(k.get("copy_kind") or ""),
                str(k.get("alloc_size") or k.get("size_class") or ""),
                str(k.get("copy_max") or k.get("copy_len") or ""),
                str(k.get("persistent") or ""),
                "yes" if k.get("scanner_covered") else "MISS: " + str(k.get("miss_reason") or "")[:50],
                str(k.get("func") or ""),
            ])
        lines.append(md_table(["syscall/mechanism", "alloc/copy", "size", "max", "persistence",
                               "scanner", "func"], table))
        lines.append("")
    if zone_objects:
        lines.append("## Zone / object map")
        lines.append("")
        table = []
        for o in zone_objects:
            if not isinstance(o, dict):
                continue
            table.append([
                str(o.get("name") or o.get("object") or ""),
                hexs(o.get("zone") or o.get("global") or o.get("address") or ""),
                str(o.get("size") or o.get("size_class") or ""),
                str(o.get("zero_on_alloc") or o.get("zeroed") or o.get("m_zero") or ""),
                str(o.get("reclaimable") or o.get("user_reclaimable") or o.get("user_bytes") or ""),
                str(o.get("allocator") or o.get("source") or "")[:40],
            ])
        lines.append(md_table(["object/zone", "address", "size", "zeroed", "reclaimable", "source"], table))
        lines.append("")
    if not zone_objects:
        lines.append("## Known object sizes (provisional — zone map still running)")
        lines.append("")
        lines.append(md_table(["object", "size", "allocator / bucket", "user-reclaimable?"], [
            ["socket", "~0x568", "UMA socket zone, M_ZERO", "no — dedicated zeroed zone"],
            ["AIO queue entry `qe`", "0x58", "malloc bucket 0x60", "yes — bind/iov spray"],
            ["EVFILT -15 hook", "0x68", "malloc bucket 0x70", "yes — bind/iov spray"],
            ["evf / osem object", "0x58 / 0x60", "malloc bucket 0x60", "yes (object); name 0x20"],
            ["kqueue object", "0x128", "malloc bucket 0x140", "yes — kqueueex/aio/ioctl"],
            ["budget object", "0x48", "malloc bucket 0x50", "yes — but create is cred-gated"],
            ["blockpool `bvmop`", "0x28", "malloc bucket 0x30", "yes — but blockpool is DMEM-gated"],
            ["ip6_pktopts", "0xd0", "malloc bucket 0xe0", "yes — IPv6 option SET is EPERM"],
            ["namei path buffer", "0x400", "UMA namei zone", "no — separate zone"],
            ["aio_suspend entry", "0x80", "UMA aio_suspend zone", "no — separate zone"],
            ["mbuf / mbuf cluster", "224 / 2048", "UMA mbuf zones", "no — separate zone"],
        ]))
        lines.append("")
    lines.append("## False positives / unresolved")
    lines.append("")
    lines.append("False positives are proximity matches where the copyin does not reach "
                 "the allocation, or the allocation is not user-controlled. They are kept "
                 "so the scanner's noise is auditable.")
    lines.append("")
    if fp:
        lines.append(md_table(["site", "reason", "source"], [
            ["%s:%s" % (r.get("func", ""), r.get("site_line", "")),
             str(r.get("notes") or r.get("reason") or "")[:140], r.get("_source", "")]
            for r in fp[:80]]))
    if unknown:
        lines.append("")
        lines.append("Unresolved rows: %d (see JSON)." % len(unknown))
    lines.append("")
    lines.append("## Important scanner misses and corrections")
    lines.append("")
    if known:
        misses = [k for k in known if isinstance(k, dict) and not k.get("scanner_covered")]
        for k in misses[:24]:
            lines.append("- **%s** — %s. %s" % (
                k.get("name") or k.get("handler") or k.get("func"),
                k.get("alloc_size") or k.get("size_class") or "",
                str(k.get("miss_reason") or "")[:140]))
    lines.append("")
    lines.append("Corrections applied after verifying the decomp:")
    lines.append("")
    lines.append("- **`ioctl` cannot hit 0x58/0x68.** It only heap-allocates when "
                 "`_IOC_SIZE > 0x80`; smaller sizes use a stack buffer, so its smallest "
                 "heap bucket is 0xa0.")
    lines.append("- **`poll` cannot hit 0x58/0x68.** It heap-allocates only when "
                 "`nfds >= 0x21`; smaller arrays are on the stack, so its smallest heap "
                 "bucket is 0x140.")
    lines.append("- **`aio_submit_cmd` cannot hit 0x58/0x68 exactly** (`count*0x28`); "
                 "count=8 gives 0x140 (kqueue class).")
    lines.append("- **`apr_resolve` count*8 can hit 0x58/0x68**, but its appid gate "
                 "(<=0xfff or ==0x10300) likely rejects a normal WebContent app; hardware "
                 "unconfirmed.")
    lines.append("- **`setsockopt`'s 0x100/0x800 buffers are option-dependent** (some are "
                 "mbuf/stack, and the accept-filter path may be stubbed). Do not treat the "
                 "0x100 row as a generic spray until the option's allocation is confirmed.")
    lines.append("")
    lines.append("## Method")
    lines.append("")
    lines.append("1. Ghidra headless decompile of 3,479 functions (sysent handlers + "
                 "BFS-reachable + UAF-candidate functions) from a read-only copy of the "
                 "`1400 Reverse Kernal` project.")
    lines.append("2. `tools/reclaim_scan.py` scans decomp for `malloc` "
                 "(`0x80e314c0`), `uma_zalloc` (`0x80644270`), `copyin` "
                 "(`0x80460eb0`), `copyinstr` (`0x80461530`) and `sooptcopyin` "
                 "(`0x80713ae0`), links allocation variables to copies, and attributes "
                 "each function to its nearest syscall handlers via the exported call graph.")
    lines.append("3. Six subagents reviewed the candidate packets against the decomp and "
                 "prior audits; results are merged here.")
    lines.append("")
    lines.append("Reproduce:")
    lines.append("")
    lines.append("```sh")
    lines.append("# decompile (read-only copy of the Ghidra project; see dump/ghidra_scripts/ExportDecomp.java)")
    lines.append("python3 tools/reclaim_scan.py dump/decomp_1400")
    lines.append("python3 tools/reclaim_merge.py")
    lines.append("python3 tools/reclaim_query.py --size 0x60")
    lines.append("python3 tools/reclaim_query.py --syscall bind")
    lines.append("```")
    lines.append("")
    lines.append("## Caveats")
    lines.append("")
    lines.append("- The dump is pre-release `r229834` (Sep 9 2026); the console is retail "
                 "`26.06-14.00.00.39`. Static rows need retail confirmation.")
    lines.append("- **The `kmem zone(s)` column is authoritative.** Some subagent `overlap` "
                 "strings still say `0x60`/`0x70`/`0x140`; those are request sizes, not kmem "
                 "zones. `0x58`/`0x60`/`0x68`/`0x48` are all **zone 128**; `0x128` is zone "
                 "512; `0x400` is zone 2048.")
    lines.append("- `malloc` buckets and UMA zones are different allocators; a same-size "
                 "UMA object is not reclaimable by user bytes unless a user-controlled "
                 "allocation exists in that zone.")
    lines.append("- Length bounds and gates are the whole game: a controlled allocation "
                 "that WebContent cannot reach is not a primitive.")
    lines.append("- The scanner links by variable flow/proximity; the subagent notes and "
                 "decomp line are the evidence.")
    lines.append("")
    open(out_md, "w").write("\n".join(lines) + "\n")

    # CSV / JSON
    cols = ["func", "site_line", "alloc_kind", "alloc_size", "size_class", "bucket",
            "buckets", "type_tag", "flags", "user_control", "copy_kind", "copy_len",
            "copy_max", "persistent", "gates", "reachable_from", "overlap", "notes",
            "confidence"]
    with open(out_csv, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for r in rows:
            w.writerow([(";".join(r.get(c) or []) if isinstance(r.get(c), list) else r.get(c, ""))
                        for c in cols])
    json.dump({"rows": rows, "zones": zones, "known_reclaims": known},
              open(out_json, "w"), indent=1)
    print("wrote", out_md, out_csv, out_json, "rows", len(rows))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workdir", default="research/reclaim_work")
    ap.add_argument("--out", default="research/reclaim_inventory.md")
    ap.add_argument("--csv", default="research/reclaim_inventory.csv")
    ap.add_argument("--json", default="research/reclaim_inventory.json")
    args = ap.parse_args()
    rows, zones, known = collect(args.workdir)
    render(rows, zones, known, args.out, args.csv, args.json)


if __name__ == "__main__":
    main()
