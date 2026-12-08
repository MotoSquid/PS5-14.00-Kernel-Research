# Re-audit — physical / direct-memory and VM mapping surfaces, PS5 14.00

**Status:** fresh subagent pass, 2026-12-01. Static only — no hardware run, no commits, no publishing.
**Image:** `dump/kernel_1400/kernel_1400.elf` (unslid; text `0xffffffff80210000`, file offset = `VA − 0xffffffff80210000 + 0x10000`; RW segment `0xffffffff81c95000` → file `0x1a95000`).
**Tables:** `dump/sysent_1400.csv`; function boundaries `dump/ghidra_out/functions.csv`.
**Page size:** 16 KiB (`>>14`). Block-pool / DMEM granularity is **64 KiB** (`>>16`).
**Scope:** `physhm_open/unlink` + fd mmap, `blockpool_*` + fd mmap/ioctl, `mmap_dmem`,
`mmap`, `mmap2`, `mprotect`, `munmap`, `shm_open/unlink` + shm mmap,
`set_vm_container`, `query_memory_protection`, `virtual_query`, `virtual_query_all`.

---

## 0. Bottom line

The two prior conclusions this pass was asked to re-verify are **both wrong in their
reasoning**, and one of them is wrong in its outcome:

1. **`physhm` is not “inert / no pager”.** The physhm file has a real `fo_mmap`
   (`fileops+0x68 = 0xffffffff80b2c000`) that calls `vm_mmap_object()` on the physhm
   `vm_object`. `mmap(fd, MAP_SHARED)` therefore *succeeds* and maps the object’s pages.
   It is still not a kernel read/write primitive — the pages are the object’s own
   anonymous pages — but the pager’s `pgo_getpages` is a **panic stub**
   (`0xffffffff80b2a450`, `"physhm_pager_getpages called"`), so a
   `madvise(MADV_DONTNEED)` + re-fault is a candidate **deterministic kernel panic**
   from WebContent (DoS, not a primitive).

2. **`blockpool_*` is not closed by “the bpool fileops has no mmap entry”.** It has one:
   `fileops+0x68 = 0xffffffff80bbac80`, and that function **creates a fresh type-`0x0b`
   object** (`FUN_80666400(0xb, …)` → pager 11 → `vm_object_allocate(0xb, len>>14)`) and
   maps it. So the `obj->type == 0x0b` check that the prior analysis treated as
   unreachable *is* reachable in principle. What still stands is that the **OOB itself is
   not reachable by this path**: the page array at `obj+0x160` is allocated at exactly
   `ceil(len/1 GiB) * 0x10000` bytes = `len/64 KiB` u32 slots, and the handler bounds the
   index by `entry->end − entry->start`, which equals the object size for a bpool `mmap`.
   The pool bookkeeping (`wrapper+0x48`) is also not seeded by `blockpool_open`, so the
   end-to-end DMEM mapping is **unproven** — probe required.

3. Confirmed as before, with exact evidence: `mmap_dmem` (628) is `EPERM` for WebContent
   (`FUN_80811260(cred) != 0` ⇒ `"[KERNEL] nonsecure WebCore process can't map DMEM."`);
   `mmap/mmap2/mprotect/munmap` are clean; `shm` is namespaced and clean;
   `set_vm_container`/`dmem_container` need cap `0x2ad`.

The one **new lead worth hardware time** is the blockpool path (a bpool fd can create a
type-`0x0b` object and the DMEM allocator `0x805cc260` has no authid/cred check in the
handler). The one **new confirmed** result is physhm `fo_mmap` + the panic pager.

---

## 1. Method and the ABI fact that broke the prior reasoning

* Ghidra headless on `dump/tmp_audit/proj` ("1400 Reverse Kernal") via a small Java
  `Decomp.java`; byte-slice disassembly with
  `objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=…` for every claim that
  mattered (flag masks, table offsets, arithmetic).
* Cross-checked data tables by reading the ELF load segments directly (Python), and
  resolved every `jmp rel32` thunk (the fileops tables point at `0x8047xxxx` thunks,
  never at the real functions — that is why searching for the real VAs in `.data`
  finds nothing).

### 1.1 `fo_mmap` is at `struct fileops + 0x68`, not `+0x48`

`kern_mmap`’s file branch does:

```
80cddf42  mov  rdi,[rbp-0x68]      ; fp
80cddf4f  mov  rsi,[rbp-0x90]      ; vm_map
80cddf61  lea  rdx,[rbp-0x70]      ; &addr
80cddf65  mov  rcx,r14             ; len
80cddf56  mov  r8d,[rbp-0x80]      ; prot
80cddf5a  and  r9d,0x3f3           ; maxprot (fget writes 0x3f7, masked to 0x3f3)
80cddf71  call 0xffffffff80ce3f70
```

and `0xffffffff80ce3f70` is
`fp = *(file+8); fn = *(fp+0x68); if (!fn) return ENOTSUP; fn(fp, map, addr, len, prot, maxprot, flags, foff, td)`.

Proof of layout: the **shm** fileops table (loaded by `shm_open` —
`lea r8,[0xffffffff8277fc98]` at `0xffffffff80a1c205`, passed to `FUN_8093a340` at
`0xffffffff80a1c213`) has
`+0x68 = 0xffffffff80477bf8 → jmp 0xffffffff80a1b1f0`, and `0x80a1b1f0` is the known
`shm_mmap` (it calls `vm_mmap_object` with the shm object). So `+0x68` is `fo_mmap`.

This matters because both prior notes inspected `+0x40/+0x48` of the physhm/bpool
tables (which are `EOPNOTSUPP`/`EINVAL` stubs) and concluded “no mmap”. The real
entries are one slot later:

| table | `+0x68` | real function |
|---|---|---|
| physhm `0xffffffff827925a0` | `0xffffffff80477c00` | `0xffffffff80b2c000` |
| blockpool `0xffffffff827a0638` | `0xffffffff80477c08` | `0xffffffff80bbac80` |
| shm `0xffffffff8277fc98` | `0xffffffff80477bf8` | `0xffffffff80a1b1f0` |

(`fp->f_data` is the Sony wrapper; the first qword of the wrapper is the `vm_object`.)

---

## 2. Per-surface result table

| # | Surface | handler VA | verdict this pass |
|---:|---|---|---|
| 629 | `physhm_open` | `0xffffffff80b2b130` → core `0xffffffff80b2a790` | **BEHAV**: sentinel `arg0==1` bypasses path *and* the mode check `0xffffffff80755470`; returns a real fd. |
| 630 | `physhm_unlink` | `0xffffffff80b2b760` → core `0xffffffff80b2b230` | NEG: name lookup + `80755470` + refcount/unlink; no mapping. |
| — | physhm `fo_mmap` | `0xffffffff80b2c000` | **CONFIRMED live mapping** (was “inert”). Only the object’s own pages; `flags&MAP_PRIVATE` ⇒ `EINVAL`. |
| — | physhm `fo_truncate` | `0xffffffff80b2be30` → `0xffffffff80b2a4e0` | grow-only (shrink ⇒ `EOPNOTSUPP`), preallocates resident pages; length+0x3fff not overflow-checked ⇒ DoS only. |
| — | physhm pager `getpages` | `0xffffffff80b2a450` | `panic("physhm_pager_getpages called")`. Reachable only if a page becomes non-resident. |
| 653 | `blockpool_open` | `0xffffffff80bb5eb0` | no cred check; fd type `0x11`, ops `0xffffffff827a0638`; pool counts `wrapper+0x48/+0x4c` left 0. |
| 654 | `blockpool_map` | `0xffffffff80bb7700` → core `0xffffffff80bb7930` | **GATE removed**: entry object type `0x0b` is now creatable by `mmap(bpoolfd)`. OOB still latent (see §3.1). |
| 655 | `blockpool_unmap` | `0xffffffff80bb7fa0` → core `0xffffffff80bb6400` | same type gate; frees PTEs/pages read from `obj+0x160`. |
| 657 | `blockpool_batch` | `0xffffffff80bb80d0` | one entry lookup for descriptor 0; later descriptors re-validated against it; no new reach. |
| 673 | `blockpool_move` | `0xffffffff80bb9400` → core `0xffffffff80bb9580` | src **and** dst must lie in the *same* entry ⇒ same object ⇒ index in range. |
| — | blockpool `fo_mmap` | `0xffffffff80bbac80` | creates type-`0x0b` object (`FUN_80666400(0xb,…)`) and maps it; needs flags high byte ≥ `0x15`, `MAP_SHARED`, `prot⊇0x33`, `foff==0`, len 2 MiB-aligned. |
| — | blockpool `fo_ioctl` | `0xffffffff80bba8d0` | `0x4010a802` stats; `0xc020a801` allocates a DMEM region via `0xffffffff805cc260` (**no authid/cred check**). |
| 628 | `mmap_dmem` | `0xffffffff80ce2a90` | **CONFIRMED gated** (see §4.1). |
| 477 | `mmap` | `0xffffffff80cdd960` → core `0xffffffff80cdd9d0` | NEG; full checks re-read (see §4.3). |
| 725 | `mmap2` | `0xffffffff80cde080` = `jmp 0x80cdd9d0` | same core; arg #5 (`uap[4]`) must be ≤ 3, fd is `uap[5]`, offset `uap[6]`. |
| 74 | `mprotect` | `0xffffffff80cde2c0` | NEG (`prot>>1&0x101 | prot&0x3f7`, `vm_map_protect` bounds). |
| 73 | `munmap` | `0xffffffff80cde150` | NEG (`CARRY8`, `map->min ≤ start`, `end ≤ map->max`). |
| 482 | `shm_open` | `0xffffffff80a1c0d0` | NEG; same `/SceWebCore/` namespace rule as physhm; `arg0==1` = unnamed. |
| 483 | `shm_unlink` | `0xffffffff80a1c560` | NEG. |
| — | shm `fo_mmap` | `0xffffffff80a1b1f0` | NEG: `PROT_WRITE ⇒ MAP_SHARED`, `foff+size ≤ OFF_MAX`, `vm_mmap_object`. |
| 559 | `set_vm_container` | `0xffffffff80ce1a60` | GATE: accepts only `{0,1}`, needs `cap_check(0x2ad)`. |
| 586 | `dmem_container` | `0xffffffff805d6a20` | GATE: set needs cap `0x2ad`; only the query (`arg==-1`) is free. |
| 547 | `query_memory_protection` | `0xffffffff80cdfa90` | **HYP**: fixed 0x18 copyout, own map only, but for type-`0x0b` entries it calls `0xffffffff80cdfc60` and can return DMEM physical info; gate `FUN_80d51880(8)`. |
| 572 | `virtual_query` | `0xffffffff80ce01a0` | **HYP**: gate `FUN_80d51880(4)`; for VA ≥ `0x7f0000000` queries the **a53mm (GPU) page tables** and copies out a 0x48 record. |
| 674 | `virtual_query_all` | `0xffffffff80ce0ed0` | **HYP**: same gate; walks own map **then the global a53mm page-table list** (`0x80cdbd60`), 0x48 records. |

---

## 3. Ranked shortlist

### 3.1 Rank 1 — blockpool fd `mmap` + `ioctl(0xc020a801)` → DMEM physical mapping (unproven end-to-end)

**Why it matters.** This is the only user-reachable path that creates a **type-`0x0b`
(DMEM) vm_object** in a WebContent address space, and the DMEM allocator it feeds
(`0xffffffff805cc260`) has **no credential / authid test in the handler**. If the pool is
provisioned, `mmap` + `blockpool_map` yields a user mapping of physical DMEM pages — the
“physical-memory mapping” the task asked for.

**Mechanism (disassembly).**

* `blockpool_open` `0xffffffff80bb5eb0`:
  `uVar10 = *uap; if (uVar10 & 0xffafffff) EINVAL;` → fd type `0x11`,
  `FUN_8093a340(fp, flags|2, 0x11, wrapper, &PTR_LAB_ffffffff827a0638)`.
  Wrapper = `malloc(0x410b0, …, 0x8102)` (zeroed). `wrapper[6] = phys base`,
  `wrapper[7] = 0x4000000000` (container 0) or `0`, `wrapper[8] = size+offset`.
* `fo_mmap` `0xffffffff80bbac80`:
  ```
  if (foff != 0) return EINVAL;
  if ((flags & 0xff000000) == 0) flags |= 0x15000000;
  else if ((int)(flags & 0xff000000) < 0x15000000) return EINVAL;
  if ((~(maxprot & prot) & 0x33) != 0) return EINVAL;   // prot must cover 0x33
  if ((flags & 3) != 1) return EINVAL;                   // MAP_SHARED
  if (!(flags & MAP_FIXED) && (len & 0x1fffff)) return EINVAL;
  obj = FUN_80666400(0xb, *fp->f_data, len, 0x33, 0, cred,
                     proc[0x5c0], proc[0x5d0]);
  if (!obj) return ENOMEM;
  return vm_mmap_object(map, addr, len, prot, 0x33, flags, obj, 0, 0, td);
  ```
  `FUN_80666400` is a pager dispatcher: `pagers[0xb]->alloc` = `0xffffffff80bb5750`,
  which does `vm_object_allocate(0xb, len>>14)` (`FUN_8066a440(0xb, len>>14)`), allocates
  a kernel VA window of `ceil(len/1GiB)*0x10000` bytes for `obj+0x160`, and preallocates
  `ceil(len/1GiB)` 64 KiB pages via `FUN_80bb9eb0(wrapper, n, 1, 1, idx)`.
* `blockpool_map` `0xffffffff80bb7700`: `addr` 64 KiB aligned, `len` 64 KiB aligned,
  `len ≤ map->max−addr`; `vm_map_lookup_entry`; requires `!(entry->eflags&2)`,
  `entry->object->type(+0x9d) == 0x0b`, `len ≤ entry->end−addr`; then
  `i9 = (addr−entry->start)>>16`, `core(map,obj,entry->start,i9,i9+len>>16,prot,…)`.
  Core `0xffffffff80bb7930` indexes `u32 *array = obj->[0x160]` and bitmap
  `obj->[0x190]` with that index.
* `fo_ioctl` `0xffffffff80bba8d0`, cmd `0xc020a801`:
  `size = uap[0]` (64 KiB aligned), `uap[3] & 0xffffff == 0`, high byte of `uap[3]` ≥ `0x10`,
  `start/end` clamped to `wrapper[0x38]/[0x40]`, then
  `FUN_805cc260(container = wrapper[0x60], 0, wrapper[0x64], proc, start, end, size, 1<<ptype, perms, 0x20000000, &base)`.
  `0xffffffff805cc260` validates ranges/alignment/power-of-two mask and carves the
  segment from the per-container DMEM free lists — **there is no `priv_check`,
  `cap_check`, authid test or `FUN_80811260` call**.

**What is still not proven (why this is Rank 1 but not “confirmed”).**

1. `FUN_805cc260` requires the container descriptor list
   (`&DAT_ffffffff83710e50 + container*0x138`, count at `+0x8e`) to have a free segment;
   `blockpool_open` only *reads* it (`FUN_805cbf50`). If the WebContent container is not
   provisioned, `ioctl` returns `EAGAIN(0x23)` and `mmap` returns `ENOMEM`.
2. `mmap`’s prealloc calls `FUN_80bb9eb0` with the “A” bitmap, which is gated by
   `wrapper+0x48`. `blockpool_open` never writes `+0x48/+0x4c`; only the ioctl bumps
   `+0x4c`. So even a successful ioctl may not satisfy the `mmap` prealloc. This is the
   first thing the probe must measure (`mmap` errno).
3. Even if the mapping works, **the OOB is not reachable**: the array is exactly sized
   (`ceil(len/1GiB)*0x10000` bytes = `len/64 KiB` u32 slots) and the index is bounded by
   `entry->end−entry->start = len` (both src and dst of `blockpool_move` must be in the
   same entry; `batch` uses one entry for all descriptors). `entry->offset` is ignored,
   but bpool `mmap` forces `foff == 0`, so there is no aliasing window. No over-long
   entry creation path was found.

**Determinism.** Fully deterministic syscall sequence; the only variability is whether
the container has a free DMEM segment of the requested size. Repeat with the same size
and it either always works or always `EAGAIN`s.

**Probe (staged, safe).**
```
fd = syscall(653, 0)                                  // blockpool_open(0)
if (fd < 0) -> "blockpool_open blocked"
st[4]; r = syscall(54, fd, 0x4010a802, st)            // ioctl stats (16 B out)
   // expect r==0; log st (used/free counters)
d = { size: 0x200000, start: 0, end: 0, pad: 0, ptype: 0x10 }
r = syscall(54, fd, 0xc020a801, &d)                   // allocate 2 MiB DMEM
   // expect 0 or EAGAIN(0x23)/EINVAL(0x16)
p = syscall(477, 0, 0x200000, 0x33, 0x15000001, fd, 0)
   // mmap: expect 0 + addr, or ENOMEM(0xc)/EINVAL(0x16)
if (p ok) { r = syscall(654, p, 0x200000, 3, 0, 0) }  // blockpool_map
   // expect 0; then store/load p[0] to prove the PTE is live
```
Record each errno separately — they discriminate “open ok / pool empty / map rejected”.

---

### 3.2 Rank 2 — physhm fd `mmap` works; `MADV_DONTNEED` reaches a panic stub (confirmed mechanism, DoS only)

**Mechanism.**

* `physhm_open` `0xffffffff80b2b130`: `cmp qword [uap],1; je sentinel`.
  Sentinel path calls core with `name = 1`, skipping both the `/SceWebCore/` prefix test
  and `FUN_80755470` (the mode/privilege check used by the named path via
  `0xffffffff80b2ad90`). Named path: `FUN_80811260(cred) != 0` (WebContent) ⇒
  `memcmp(path,"/SceWebCore/",12)` must match, else `ENOENT` + log
  (`0xffffffff80a1bf30`).
* Core `0xffffffff80b2a790` anonymous branch: `flags&3 != 0`, `flags < 0x200000` ⇒
  `FUN_80b2ac60(…, mode, …, cred, proc[0x5c0], proc[0x5d0], 1)` ⇒
  `FUN_80666400(10, 0, 0, 0, 0, …)` ⇒ pager 10 `alloc` `0xffffffff80b2a28b` ⇒
  `vm_object_allocate(0xa, 0)`; object type `+0x9d = 0xa`.
* `fo_mmap` `0xffffffff80b2c000`:
  ```
  if (flags & 2) return EINVAL;                 // MAP_PRIVATE forbidden
  allow = (word[fp+0x24] & 1) ? 0x11 : 0;       // same f_flag-style field as shm_mmap
  allow = (word[fp+0x24] & 2) ? allow|0x22 : allow;   // -> 0x33 for O_RDWR
  vm_object_reference(obj = *fp->f_data);
  return vm_mmap_object(map, addr, len, prot, maxprot & allow, flags, obj, foff, 0, td);
  ```
* `fo_truncate` `0xffffffff80b2be30`: `pages = (len+0x3fff)>>14`; if `pages < obj->size`
  ⇒ `EOPNOTSUPP(0x2d)`; else `0x80b2a4e0(obj, pages)` allocates and `vm_page_insert`s
  every page (so the mapping is resident and faults do not hit the pager).
* Pager 10 `getpages` = `0xffffffff80b2a450`, which is
  `assert/backtrace/printf("physhm_pager_getpages called")/ud2` — a **panic**, not an
  error return. `pgo_dealloc` `0xffffffff80b2a320` sets `obj->type = 5`.

**Why it is still not a primitive.** The pages are ordinary anonymous pages owned by
your own object; `fo_mmap` gives you nothing you did not already allocate. `foff` is not
range-checked in `fo_mmap`, but a fault at `pindex ≥ obj->size` is the stock
`vm_fault` size check (SIGBUS), and in-range pages are preallocated, so the pager is
normally never entered.

**The DoS.** `0xffffffff804d63f0` = `vm_map_madvise`; for `behav != 5` it calls
`0xffffffff8066bfe0(obj, start_idx, end_idx, behav)`, which for `behav = 4`
(`MADV_DONTNEED`) finds the resident page (`0x80db1860`) and frees it
(`0x80db4ef0`), with no object-type filter (the type gate in that function is only the
`behav == 5` / `free_stack` branch). The next access is a non-resident fault on a
type-`0xa` pager object ⇒ `pgo_getpages` ⇒ panic.

**Determinism.** 100 % for `mmap` success (given the syscalls are unfiltered); the panic
is deterministic once the page is evicted. **Warning: this panics the kernel** — run it
as the last, separate test.

**Probe P1 (safe).**
```
fd = syscall(629, 1, 2, 0, 0)          // physhm_open(path=1, O_RDWR, mode 0, 0)
   // expect fd>=0 ; prior claim predicted failure/death
r  = syscall(480, fd, 0x4000)          // ftruncate -> 1 page, resident
p  = syscall(477, 0, 0x4000, 3, 1, fd, 0)   // mmap(NULL,16K,RW,MAP_SHARED,fd,0)
   // expect 0 + addr (this is the discriminator vs the old note)
*(u64*)p = 0x4141414141414141; read back -> must round-trip
q  = syscall(477, 0, 0x4000, 3, 1|2, fd, 0) // MAP_PRIVATE  -> expect EINVAL(0x16)
```
**Probe P2 (panic; separate run).** after P1 succeeds:
`madvise(p, 0x4000, 4)` then read `p` → expect `physhm_pager_getpages called`.

---

### 3.3 Rank 3 — `virtual_query` / `virtual_query_all` (572 / 674): cross-VMspace / a53mm information leak (gate unverified)

**Mechanism.**

* Both start with `if (FUN_80d51880(4) != 0) return EINVAL;`
  (`0xffffffff80d51880` = `p = proc[0x3e8]; if (!p) return true; return (p->[0x140] & bit) != 0;`).
  So the syscall requires `proc+0x3e8 != 0` and bit 4 clear. `query_memory_protection`
  (547) uses bit 8.
* `virtual_query_all` `0xffffffff80ce0ed0`: `uap[4]` must be `0x40000000`; walks the
  caller’s map entries copying 0x48-byte records; when
  `FUN_80cdaa80(proc[0xbc]) == 0` it additionally walks the **global a53mm (GPU) page
  table list** from `0x80000000000` upward via `0xffffffff80cdbd60`, converting entries
  with byte-swaps (`local_c0 >> 32 | local_c0 << 32`) — these records carry physical
  address fields (`local_d8/local_d0/local_c8`) for GPU mappings of *other* processes.
* `virtual_query` `0xffffffff80ce01a0` does the same for a single VA (32-byte record,
  or 0x48 with flag `0x20000`), including a53mm lookups for `VA ≥ 0x7f0000000`.
* For type-`0x0b` entries both reach `0xffffffff80cdfc60`, which calls
  `0xffffffff80bb7410` / `0xffffffff805cdee0` to resolve DMEM physical info into the
  record (`param_4+0x1c`, `param_4[2]`).

**Determinism.** If the gate passes, the walk is deterministic and bounded by the user
count/size. If the gate fails, `EINVAL` immediately — trivially distinguishable.

**Probe.**
```
buf[0x48*8]; out;
r = syscall(674, buf, 0x48, 8, &out, 0x40000000)
   // EINVAL(0x16) => gate; 0 => inspect out records, look for phys-looking values
r2 = syscall(572, 0x80000000000, 0, rec, 0x48)
```
This is a leak-class candidate (KASLR/physical-address disclosure + cross-process GPU
map layout), not yet a write primitive. It overturns the blanket “NEG” in
`subagent_vm_mmap.md` only if the gate is clear for WebContent.

---

### 3.4 Rank 4 — `mmap_dmem` (628): prior “EPERM” conclusion **CONFIRMED** (exact expression)

`0xffffffff80ce2a90`:
```
if (FUN_808114f0(cred)) return EPERM;            // cred[0x6f]&0x40 && cred[0x82]&0x80
if (FUN_80811530(cred)) { log; return EPERM; }   // cred[0x82]&0x40
if (FUN_80811260(cred)) {                        // <-- WebContent hits this
    log("[KERNEL] nonsecure WebCore process can't map DMEM.\n");
    return EPERM;
}
```
`FUN_80811260` `0xffffffff80811260`:
```
v = cred[0x58] - 0x4800000000100004;
if (v < 0x10 && (0xe001 >> v) & 1) return 1;      // authids …04 + {0,13,14,15}
if (cred[0x58] == 0x4800000000101010) return 1;
return 0;
```
So for WebContent (`authid ∈ {0x4800000000100004, …1010}`) the third gate returns 1 and
the syscall returns `EPERM(1)` before any range/flag logic. `batch_map` op-0 reaches the
same function, hence the same gate. No sentinel/flag bypass exists in the handler: the
only pre-gate reads are `proc[0x5d4]` (a size threshold that only changes `prot` width)
and `proc[0x5c0]` (container).

**Determinism.** 100 % `EPERM` for a WebContent authid, regardless of arguments.

**Probe (expected negative).** `syscall(628, 0, 0x4000, -1, 3, 1, 0)` → `-1/EPERM`.

---

### 3.5 Rank 5 — `mmap` / `mmap2` / `mprotect` / `munmap` / `shm`: prior “clean” conclusion **CONFIRMED**

Re-checked with disassembly rather than the decompiler:

* **`mmap` core** `0xffffffff80cdd9d0`:
  `flags & 0xff000000 != 0x1000000 ⇒ keep full flags`, then
  `flags &= 0xffeeffff`, then `flags &= ~0x40`; high byte `hb` rejected when
  `hb − 0x40 < 0xffffffce` (i.e. `0x40..0x7d`); `MAP_FIXED` path:
  `addr −= (foff & 0x3fff)`, require `(addr & 0x3fff)==0`, `addr ≥ map->min`,
  no carry on `addr+len`, `addr+len ≤ map->max`; file path `fget` (maxprot `0x3f3`),
  `fo_mmap`. Nothing uses the user’s `foff` as a kernel pointer.
* **`mmap2`** `0xffffffff80cde080` is literally `jmp 0xffffffff80cdd9d0`; the only
  difference is the 7-argument uap: `uap[4]` is a small enum validated `≤ 3` in the
  core, `uap[5]` is the fd, `uap[6]` the offset. (Prior note’s “7th arg is an enum” is
  off by position; the *constrained* argument is the 5th.)
* **`mprotect`** `0xffffffff80cde2c0`: `prot = (prot>>1 & 0x101) | (prot & 0x3f7)`,
  `CARRY8` check, `vm_map_protect` enforces `prot ⊆ max_prot` (`max_prot ≤ 0x3f3`).
* **`munmap`** `0xffffffff80cde150`: `len != 0`, `CARRY8`, explicit
  `map->min ≤ start && end ≤ map->max` before `vm_map_remove`.
* **`shm_open`** `0xffffffff80a1c0d0`: 0x400 buffer, `copyinstr`, `arg0==1` ⇒ unnamed
  object (never dereferences the pointer), WebContent restricted to names beginning
  `/SceWebCore/` (same `FUN_80811260` + `memcmp` pattern as physhm); FNV hash under
  bucket mutex `0xffffffff83cb04e0`; object refcount `+0x10`.
* **shm `fo_mmap`** `0xffffffff80a1b1f0`: `PROT_WRITE` requires `MAP_SHARED`; range lock
  over `[0,size)`; `foff + size ≤ OFF_MAX`; `vm_mmap_object` with the shm object; no
  `foff ≥ shm_size` check — same as 11.4 (behavioural, not a regression).

### 3.6 Rank 6 — device `d_mmap` census (not done; the one untouched phys-memory door)

Not covered by this pass: `fo_mmap` implementations behind character devices
(`cdevsw.d_mmap`). `0xffffffff80ce3f70` dispatches to whatever `fp->f_ops->fo_mmap` is;
devfs’ fo_mmap in turn calls the driver’s `d_mmap(dev, foff, prot)`. A driver that maps
`foff` to a physical address without a range check (the `/dev/mem` shape) would be the
cleanest primitive, and it is orthogonal to everything above. Suggested probe from the
existing harness: for each fd the sandbox already holds (0,1,2) and each openable
`/dev/*`, call `mmap(NULL, 0x4000, 3, MAP_SHARED, fd, 0)` and, on success, probe
`foff = 0x1000`, `0x40000000`, `0x100000000` for aliasing.

---

## 4. Confirmations and corrections, in one place

### 4.1 Confirmed priors (with the decisive instruction)

1. **`mmap_dmem` EPERM for WebContent** — `0x80ce2b3b call 0x80811260` then
   `jne` to the `"[KERNEL] nonsecure WebCore process can't map DMEM."` log and
   `mov eax,1`. `80811260` returns 1 for the WebContent authid set.
2. **`batch_map` dmem branch is the same function** — only caller of
   `0xffffffff805d3e70` (RefList: sole call at `0x80ce2e51`), which is reached only from
   `0x80ce2a90`.
3. **`set_vm_container` / `dmem_container` are `cap_check(0x2ad)` gated** —
   `0x80ce1a60` accepts only `{0,1}` after `FUN_80d052d0(td, 0x2ad)`;
   `0x805d6a20` accepts `idx < 5` after the same cap.
4. **`mmap`/`mmap2`/`mprotect`/`munmap`/`shm` are clean** — see §3.5.

### 4.2 Corrections

| prior statement | this pass |
|---|---|
| “physhm fd has no pager; mmap is inert / first fault kills” | fd **has** `fo_mmap` at `fileops+0x68` = `0x80b2c000`; `mmap(MAP_SHARED)` maps the object. In-range pages are preallocated by `ftruncate`; `pgo_getpages` is a **panic** stub reachable via `MADV_DONTNEED`. |
| “blockpool fileops has no mmap entry” | `fileops+0x68` = `0x80bbac80`; it creates and maps a type-`0x0b` object (`FUN_80666400(0xb,…)`). |
| “only `mmap_dmem` maps a type-`0x0b` object” | `mmap(bpoolfd)` also does (subject to pool provisioning). |
| “blockpool_map OOB is reachable once a type-`0x0b` entry exists” | Not by this path: array is `ceil(len/1GiB)*0x10000` B = exactly `len/64 KiB` u32 entries; index bounded by `entry->end−entry->start = len`; `foff` forced 0; `move` requires src/dst in the same entry. |
| “physhm anonymous sentinel only skips the sandbox prefix check” | it also skips `FUN_80755470` (the mode/privilege check) entirely — but the resulting object is unlisted and private, so it grants nothing. |
| “mmap2’s 7th arg is an enum” | core validates `uap[4]` (the 5th arg) as an enum `≤ 3`; `uap[5]` = fd, `uap[6]` = offset. |

---

## 5. Residual / not covered

* **No hardware run.** Every errno above is a static prediction; the blockpool pool
  state (`wrapper+0x48/+0x4c`, bitmaps at `+0x70/+0x20890`) is the least certain part.
* **`ceiling(len/1GiB)` prealloc in the blockpool pager** (`0x80bb5750`) is odd
  (one 64 KiB page per GiB of object). I did not determine whether that is a deliberate
  “first page of each GiB” pin or an arithmetic bug; it does not by itself create an OOB
  because the array is sized from the same expression.
* **`FUN_80d51880`’s backing object (`proc+0x3e8`)** was not identified. The 547/572/674
  verdicts hinge on whether it is non-NULL and bit 4/8 clear for WebContent.
* **`d_mmap` / `cdevsw` census** (§3.6) — the remaining route to a raw physical map.
* **Cross-process physhm attach**: named physhm objects are global and
  `physhm_open` only restricts WebContent to the `/SceWebCore/` prefix; the per-object
  mode check `FUN_80755470` is the only barrier. If another process publishes a
  `/SceWebCore/*` physhm with permissive mode, WebContent gets a shared mapping of it
  (userland-level read/write, not kernel memory). Worth one probe if such a name is known.

## 6. Probe safety note

P1 (§3.2) is non-destructive and answers the main question (“does physhm mmap work?”).
P2 (`MADV_DONTNEED` + re-fault) is expected to **panic** the kernel; run it only as a
separate, final test, after the console state is saved, because a panic on retail
firmware forces a reboot and may require a filesystem check. The blockpool probe
(§3.1) is non-destructive at every stage.

*No files were modified outside this report; temporary Ghidra/disassembly artifacts were
kept under `research/.tmp_phys/` and removed after writing.*
