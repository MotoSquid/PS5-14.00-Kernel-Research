# Reclaim inventory work packets

Goal: for each candidate kernel allocation site, decide whether a WebContent
caller can place **attacker-controlled bytes** in an allocation of a given
**size class / zone**, and whether that allocation can **reclaim a freed kernel
object** (UAF overlap).

Local-only. Do not publish, commit, or upload. Do not edit files outside
`research/reclaim_work/`.

## Inputs

- `partN.json` — rows produced by `tools/reclaim_scan.py` from the Ghidra
  decompile of the 14.00 kernel. Each row has `func`, `alloc_line`,
  `alloc_kind`, `alloc_size`, `alloc_type`, `alloc_flags`, `alloc_dst`, and
  `copies[]`, plus nearest-handler syscall attribution (`syscalls`, `depth`).
- `/tmp/opencode/decomp1400/<func>.c` — full Ghidra decomp for that function.
- `dump/sysent_1400.csv` — syscall -> handler.
- `research/pivot_findings.md`, `research/subagent_deterministic_uaf.md`,
  `research/subagent_uaf_field_frees.md`, `research/prolapse_build.md`,
  `research/blockpool_analysis.md`, `AGENT.md` §2/§6 — object sizes, zones,
  UAF candidates.

## Known primitive addresses (14.00)

| addr | meaning |
|---|---|
| `0xffffffff80e314c0` | malloc(size, type, flags) |
| `0xffffffff80e31770` | free(ptr, type) |
| `0xffffffff80644270` | uma_zalloc(zone, flags, size?) |
| `0xffffffff80644ab0` | uma_zfree |
| `0xffffffff80460eb0` | copyin(user, kva, len) |
| `0xffffffff80461530` | copyinstr(user, kva, max, &len) |
| `0xffffffff80460e00` | copyout |
| `0xffffffff80713ae0` | sooptcopyin |
| `0xffffffff807155b0` | soopt_mcopyin |
| `0xffffffff80461810` | bcopy (kernel-internal, not user) |

Malloc buckets (FreeBSD): 8,16,32,48,64,80,96,112,128,160,192,224,256,320,384,
448,512,640,768,896,1024,...  A user buffer only reclaims a freed *malloc*
object in the same bucket. UMA zones are separate and usually `M_ZERO`.

## Required output (partN_out.json)

A JSON array of objects:

```json
{
  "func": "ffffffff...",
  "site_line": 47,
  "alloc_kind": "malloc|uma_zalloc|other",
  "alloc_size": "literal or expression",
  "size_class": "0x20",
  "type_tag": "0xffffffff...",
  "flags": "0x102",
  "user_control": "yes|partial|no|false-positive",
  "copy_kind": "copyin|copyinstr|sooptcopyin|none",
  "copy_len": "literal or expression",
  "copy_max": "max user bytes if bounded",
  "persistent": "transient|object-lifetime|until-close|until-unlink|unknown",
  "freed_by": "function/address if known",
  "gates": ["cred/authid/cap/length checks"],
  "reachable_from": ["syscall names"],
  "overlap": ["known object/zone of same size, e.g. AIO qe 0x58"],
  "notes": "one or two sentences",
  "confidence": "high|medium|low"
}
```

Rules:
- If the malloc and copyin are not actually linked (proximity false positive),
  say `user_control: "false-positive"` and why.
- If the copyin length is user-controlled but bounded, give the bound.
- If the allocation size is user-controlled, say so explicitly.
- Distinguish **persistent** (stays in a kernel object) from **transient**
  (freed before the syscall returns); transients cannot reclaim a UAF that is
  used later.
- Note `M_ZERO`/UMA vs malloc; a UMA object is not reclaimable by user bytes
  unless a user-controlled allocation exists in that zone.
- Cite the decomp line and the exact call text in `notes`.
