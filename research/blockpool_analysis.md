# Static analysis — Sony `blockpool_*` syscalls, PS5 14.00

**Target:** `dump/kernel_1400/kernel_1400.elf` (unslid, `TEXT_BASE 0xffffffff80210000`,
text file offset `VA - 0xffffffff80210000 + 0x10000`)
**Userland:** `dump/libkernel_web.sprx` (`file_offset = RVA + 0x4000`)
**Mode:** static only. No hardware, no commits.
**Date:** 2026-11-29
**Companion:** `research/audit_sony_objects.md` §3.2 / §4.6 (this note supersedes the
"16-KiB page" statement there — the page unit is **64 KiB**, see §4.1).

---

## 0. Verdict in one paragraph

`blockpool_map/unmap/batch/move` contain a real missing-bounds bug: they derive a
64-KiB page index from the **user VA minus `vm_map_entry->start`** and pass it to a
core that reads/writes a `u32[]` at `vm_object+0x160` and a bitmap at
`vm_object+0x190`, validating the range only against the `vm_map_entry`, never
against the object's page-array length. `entry->offset` is ignored. However, every
one of the five handlers **requires an existing `vm_map_entry` backed by a vm_object
of type `0x0b`**, and type `0x0b` is the DMEM/block-pool pager (`pagers[11]`).
`blockpool_open` does **not** create such an object; it only returns a `bpoolfd`.
The only user path that maps a type-`0x0b` object is `mmap_dmem` (0x274), which
explicitly rejects a nonsecure WebCore authid. **From WebContent the map/unmap/
batch/move calls therefore fail at the type check with `EINVAL` and the OOB is not
reachable.** The bug is a genuine kernel memory-safety issue for a process that
already holds DMEM access (game/app/cross-container), not a WebContent → kernel
primitive. Ranked verdict in §7.

---

## 1. Syscall ABI

libkernel_web stubs (confirmed bytes: `mov rax,imm; mov r10,rcx; syscall; jb err`):

| Syscall | No. | Stub RVA | Kernel handler | narg |
|---|---:|---:|---|---:|
| `blockpool_open`   | 0x28d (653) | 0x1ba70 | `0xffffffff80bb5eb0` | 1 |
| `blockpool_map`    | 0x28e (654) | 0x1b810 | `0xffffffff80bb7700` | 5 |
| `blockpool_unmap`  | 0x28f (655) | 0x1d2b0 | `0xffffffff80bb7fa0` | 3 |
| `blockpool_batch`  | 0x291 (657) | 0x1bf50 | `0xffffffff80bb80d0` | 4 |
| `blockpool_move`   | 0x2a1 (673) | 0x1d530 | `0xffffffff80bb9400` | 4 |

The sysent table is at `0xffffffff810a1fa8`, stride `0x30`; entries 653/654/655/657/673
point at trampolines `0xffffffff80470e20/e28/e30/e38/e58` which tail-jump to the
handlers above. The handlers take `(struct thread *td, register_t *args)`; the
decompiler's `param_1` is `td`, `param_2` is the user args array.

Argument decoding (from the handlers):

* `open(flags)` — `flags & 0xffafffff` must be 0, i.e. only bits `0x400000` and
  `0x100000` are accepted (0 is fine). Returns an fd (installed in `td->td_retval[0]`,
  `td+0x408`).
* `map(addr, len, prot, flags, 0)` — `addr`/`len` 64-KiB aligned; `flags & 0xffffffcc == 0`;
  `arg[4] == 0`; `prot` ∈ {0,3,10} (when `vm_map+0x244 & 2 == 0`) or `prot >= 0xb`.
  Returns 0 or an errno.
* `unmap(addr, len, flags)` — `flags` must be 0; both 64-KiB aligned.
* `batch(descs, count, out_count, 0)` — `count >= 0`, `arg[3] == 0`. Copies 0x20-byte
  descriptors with `copyin`, writes processed count back with `copyout`.
* `move(src, dst, len, 0)` — all 64-KiB aligned, `src != dst`, `arg[3] == 0`.

Error codes seen: `0x16` = `EINVAL` (22), `0xd` = `EACCES` (13), `0x18` = `EMFILE`
(24), `0x2d` = `EOPNOTSUPP` (45, unknown batch op).

---

## 2. Object model

### 2.1 vm_object of type 0x0b

`vm_object` is 0x1c8 bytes (`vm_object_allocate` wrapper `0xffffffff8066a440`,
initializer `0xffffffff80669ff0`). Relevant fields:

| Offset | Meaning |
|---:|---|
| `+0x88` | size (used to derive the page-array length) |
| `+0x9d` | object type byte; **0x0b = blockpool/DMEM pager** |
| `+0xe8` | parent/container pointer passed to the page allocator |
| `+0x158` | creating proc (`blockpool_open`-time `current proc`) |
| `+0x160` | `u32 *` page array (physical page numbers), one entry per 64-KiB page |
| `+0x168/+0x174/+0x180` | three `int` mapping-descriptor slots (init `-1`) |
| `+0x190` | `u8 *` bitmap (1 bit per 64-KiB page, 32 pages/byte) |
| `+0x198` | descriptor count |
| `+0x19c` | flags byte |

Object type `0x0b` is registered as pager index 11:
`pagers[11]` at `0xffffffff81d03e58` → ops table `0xffffffff827a04f0`
(6 other entries are normal object types; `0xffffffff81d03e00` is `pagers[0]`).

```
pagers[11] = 0xffffffff827a04f0
  +0  init       -> 0xffffffff80bb5710   (mtx/list setup, name "blockpool")
  +8  alloc      -> 0xffffffff80bb5750   (creates the object + page array + bitmap)
  +0x10 dealloc  -> NULL
  +0x18 terminate-> 0xffffffff80bb5a40   (frees pages, array, bitmap)
  +0x20 getpages -> 0xffffffff80bb5d30   (returns 2)
  +0x30 haspage  -> 0xffffffff80bb5d40
  +0x38 unswapped-> 0xffffffff80bb5d70
```

`vm_pager_allocate` dispatcher is `0xffffffff80666360` (indexes `pagers[type]`,
calls `[ops+8]` with `(handle, size, prot, off, cred, 0, -1)`). **No call site in this
image passes type 0x0b**; the DMEM container objects are created by the DMEM
subsystem (`0xffffffff805d9600` region, container descriptors at
`0xffffffff83710e50 + idx*0x138`, object pointer at descriptor `+0x40`) and the
per-container object is the `+0x9d == 0x0b` object that `blockpool_*` matches.

### 2.2 Page array and bitmap sizing (from `0xffffffff80bb5750`)

For pager alloc size `S` (bytes in `rsi`):

```
obj->size        = S >> 14                          ; 0x80bb595d-0x80bb5970
N (array slots)  = ((obj->size) + 0xffff) >> 16     ; 0x80bb5802-0x80bb5814
page_array       = malloc(N * 4)                    ; 0x80bb5826
bitmap           = malloc(S >> 21)                   ; 0x80bb59a2 (over-allocated)
FUN_80bb9eb0(container, N, 1, 1, page_array)         ; fills physical page numbers
obj->type        = 0x0b                             ; via FUN_8066a440(0xb, ...)
```

`0xffffffff80bb5a40` (terminate) confirms the unit: it walks `N` steps of `+0x10000`
(64 KiB), frees `N*0x10000` bytes, then frees the `N*4` array and the bitmap. So the
invariant used by the whole subsystem is:

```
page_array length  ==  obj->size / 0x10000
page index unit    ==  0x10000  (64 KiB)
```

### 2.3 vm_map_entry fields used

| Offset | Meaning |
|---:|---|
| `+0x20` | start VA |
| `+0x28` | end VA |
| `+0x50` | vm_object pointer |
| `+0x60` | eflags; bit 1 = `MAP_ENTRY_IS_SUB_MAP` |

`entry->offset` is **not read anywhere** in the five handlers or their cores.

---

## 3. Control flow

### 3.1 `blockpool_open` 0x80bb5eb0

```
flags = args[0]
if (flags & 0xffafffff) return EINVAL
proc     = curthread->td_proc
ptype    = proc->p_ptype   (+0x5d0)
container= proc->p_dmem_container (+0x5c4)
bp = malloc(0x410b0)                      ; 0xffffffff80e314c0
strcpy(bp+0x28, "bpoolfd")
bp->container = container                 ; bp+0x60
bp->ptype     = ptype                     ; bp+0x64
obj = container_descriptor(container, 0)  ; 0xffffffff805cc230
bp->base_flag = (container == 0) << 0x26  ; 0x4000000000
bp->base      = region_lookup(obj,0,...) + bp->base_flag
bp->size      = region_size(obj,...)      ; 0xffffffff805cbfc0
if (ptype >= 0) {
    if (per_ptype_limit[ptype] <= per_ptype_count[ptype]) { free; return EMFILE; }
    per_ptype_count[ptype]++;
}
list_insert(global_bpool_list, bp); bp->refcount = 1
r = fd_alloc(td, &fp, &fdnum, flags|2, 0)  ; 0xffffffff80938af0
if (r) { if (--bp->refcount == 0) bp_free(bp); return r; }
fd_install(fp, flags|2, 0x11, bp, &bpool_fileops_827a0638)
td->td_retval[0] = fdnum
return 0
```

*No credential / capability check.* It only enforces a per-`ptype` count.
`ptype < 0` skips the count entirely.
The returned file has ops `0xffffffff827a0638`; its entries (`0x80bba8b0…0x80bbac80`,
`0x8093bd30/40`) are bpoolfd read/write/ioctl/stat/close style ops. **There is no
`d_mmap`/`fo_mmap` in it**, so `mmap(2)` of this fd cannot produce a VM mapping, and
the fd is not a DMEM container descriptor.

Caveat for probing: `container_descriptor(-1, 0)` dereferences `NULL+0x5c4`
(`0xffffffff805cc230`: `cmp edi,-1; jne; mov edi,[rsi+0x5c4]` with `rsi=0`).
`blockpool_open` passes `container = proc->p_dmem_container` with no `-1` guard, so a
process whose container field is `-1` would fault in kernel. WebContent is expected
to have a valid container (the stub is shipped in `libkernel_web`), but this is the
one panic-risk in the probe (§6).

### 3.2 `blockpool_map` 0x80bb7700

```
addr=args[0], len=args[1], prot=args[2], flags=args[3], arg4=args[4]
vm_map = td->td_proc->vmspace (+0x200)      ; 0xffffffff80bb7720
if (addr < vm_map->min || addr >= vm_map->max) return EINVAL
if (addr & 0xffff) return EINVAL
if (len & 0xffff) return EINVAL
if (len > vm_map->max - addr) return EINVAL
... prot/flags validation (see §1) ...
vm_map_lock(vm_map)
if (!vm_map_lookup_entry(vm_map, addr, &entry)) return EINVAL
if (entry->eflags & 2) return EINVAL                 ; no sub-maps
obj = entry->object; if (!obj) return EINVAL
if (obj->type != 0x0b) return EINVAL                  ; 0xffffffff80bb786a
if (len > entry->end - addr) return EINVAL
vm_map->refcount++                                    ; +0x1c4
start = (addr - entry->start) >> 16                   ; 0x80bb78a2-a5
count = len >> 16
core(vm_map, obj, entry->start, start, start+count, flags, prot)
vm_map_unlock(vm_map)
```

The core is `0xffffffff80bb7930`.

### 3.3 `blockpool_unmap` 0x80bb7fa0

Same lookup/validation minus prot, then

```
start = (addr - entry->start) >> 16                   ; 0x80bb8082-8085
count = len >> 16
core_unmap(vm_map, obj, entry->start, start, start+count)   ; 0xffffffff80bb6400
```

`0xffffffff80bb6400` also has a caller in the VM layer at `0xffffffff804d12ff`
(type-0x0b object teardown), which is why a type-0x0b mapping is freed correctly on
process exit.

### 3.4 `blockpool_batch` 0x80bb80d0

```
descs=args[0], n=args[1] (int), out=args[2], arg3 must be 0
copyin(descs, &d, 0x20)
vm_map_lock; vm_map_lookup_entry(vm_map, *(u64*)(d+8), &entry)
require entry, !(entry->eflags&2), obj=entry->object, obj->type==0x0b
for (i = 0; i < n; i++) {
    switch (d.op) {
      case 1: helper_map(vm_map,obj,entry->start,entry->end,&d); break;
      case 2: helper_map2(...); break;
      case 3: helper_unmap(...); break;
      case 4: helper_unmap2(...); break;
      case 5: helper_move(...); break;
      default: return EOPNOTSUPP;   /* with processed count copied out */
    }
    if (err) break;
    copyin(descs + (i+1)*0x20, &d, 0x20)
}
copyout(&processed, out, 4)
```

Descriptor layout (0x20 bytes): `+0 u32 op`, `+4 u32 must_be_0`, `+8 u64 addr`,
`+0x10 u32 len` (low 16 bits must be 0), `+0x18 u8 mode`, `+0x19 u8 prot`.

**Important:** the entry is looked up **once**, from descriptor 0. Every later
descriptor is validated against descriptor 0's `entry->start/end` (`0x80bb842a-844b`
and the per-helper copies), not its own entry. This is a stale-entry bug, but it
still only allows addresses inside `[entry0->start, entry0->end)`, so it does not
add reach beyond entry 0's length. Helpers: `0x80bb83f0` (map), `0x80bb8520` (map2),
`0x80bb8a20` (unmap), `0x80bb8ab0` (unmap2), `0x80bb9330` (move).

### 3.5 `blockpool_move` 0x80bb9400

```
src=args[0], dst=args[1], len=args[2], arg3 must be 0
lookup(src, &entry); require type 0x0b
require dst >= entry->start && dst < entry->end
require len <= entry->end - src && len <= entry->end - dst
require src != dst
src_i = (src - entry->start) >> 16
dst_i = (dst - entry->start) >> 16     ; same entry, same base
core_move(vm_map, obj, entry->start, src_i, dst_i, len>>16)  ; 0xffffffff80bb9580
```

`0xffffffff80bb9580` operates on `obj+0x160/0x190` and the three descriptor slots at
`obj+0x168/0x174/0x180`; it rounds indices to 32-page groups and calls
`0xffffffff80bb6220` (range reserve) before moving entries. No object-size check.

---

## 4. The OOB, precisely

### 4.1 Page unit and index

The unit is **64 KiB** (`>>16`), not 16 KiB:

* `blockpool_map` `0xffffffff80bb78a2`: `sub r14, rdx` (`r14 = addr`, `rdx = entry->start`)
* `0xffffffff80bb78a5`: `shr r14, 0x10`
* `0xffffffff80bb78ac`: `add r15d, r14d` (`end index = start index + len>>16`)
* `blockpool_unmap` `0xffffffff80bb8073/8082/8085`
* `blockpool_move` `0xffffffff80bb9538/953f/9543` (`shr r12/r14/r15, 0x10`)

The value is truncated to 32-bit (`mov ecx,r14d`) and used directly.

### 4.2 What is indexed

In `0xffffffff80bb7930` (map core):

```
r14 = obj->page_array            ; [obj+0x160], 0x80bb7a00
r8  = obj->bitmap                ; [obj+0x190], 0x80bb7a21
loop: cmp dword [page_array + start*4 + i*4], 0    ; 0x80bb7a50  <-- OOB READ
...
bitmap_byte = bitmap + (start>>5)
add byte [bitmap_byte], chunk_pages               ; 0x80bb7c9c  <-- OOB RMW WRITE
...
mov dword [page_array + start*4 + i*4], phys|flags; 0x80bb7ccc  <-- OOB WRITE
```

In `0xffffffff80bb6400` (unmap core) the same index range selects page-array slots
that are passed to the PTE removal/free path
(`0xffffffff80bb6710` then `0xffffffff80afdc50(vm_map->pmap, list)`), i.e. **physical
pages read from OOB memory are freed**.

### 4.3 Why the existing checks do not bound it

The handler checks only:

```
len <= entry->end - addr        ; 0xffffffff80bb7877-7881 / 0x80bb805e-8061
```

So the index is bounded by `(entry->end - entry->start) >> 16`, i.e. by the
**mapping length**, while the array length is `obj->size >> 16`, i.e. by the
**object length**. Two independent reasons they can disagree:

1. **`entry->offset` is ignored.** Correct math for an object-backed mapping is
   `obj_page = (entry->offset >> 16) + ((addr - entry->start) >> 16)`. The code uses
   only the second term. For a mapping made at container offset `O != 0`, map/unmap
   therefore touch container pages `[0, len)` instead of `[O/64K, O/64K+len)`. This is
   a **wrong-page aliasing / wrong-page free**, deterministic, but usually still
   inside the array.
2. **No `entry` length vs `obj->size` check.** `vm_map_insert` for a type-0x0b object
   (the 0xb special case at `0xffffffff804cff25`) does not compare the requested
   `end-start` to `obj->size`; we found no such comparison in the insert path or in
   `vm_map_lookup_entry`. If any create path yields `entry->end-entry->start >
   obj->size`, every page of the tail is OOB.

The only user create path for a type-0x0b entry is `mmap_dmem` (0x274), which caps
`offset` and `offset+len` at `0x4fffffffff` (20 GiB) via fixed constants
(`0xffffffff805d3eac-3ecf`) and does **not** compare against the container object's
`+0x88`. A container smaller than the requested mapping therefore produces an
over-long type-0x0b entry; `blockpool_map` on the tail then indexes past the page
array. Whether the container can actually be smaller than the 20-GiB cap at the
time of the mapping is DMEM-policy dependent (resize/recreate paths exist:
`dm_resize_segment`, `blockpool_recreate`), so this is **latent and
configuration-dependent**, not proven for a stock container.

### 4.4 Practical effect

Given an over-long type-0x0b entry (or an aliased offset mapping):

* `cmp dword [array+idx*4],0` — OOB read; influences whether the core takes the
  "already mapped" early exit (`0x80bb7d67`).
* `add byte [bitmap+idx/32], n` — OOB read-modify-write in the heap, attacker
  influences `n` (1..32 pages per chunk).
* `mov dword [array+idx*4], phys|flags` — OOB 4-byte heap write with an
  allocator-supplied physical page number. Corrupts whatever chunk follows the
  page array (another vm_object, pager ops, etc.).
* unmap: physical page numbers read from OOB slots are freed and the PTEs pointing
  at them removed → arbitrary/double free of physical pages, then remap via `map`.
* Because the same array values are installed into user PTEs, an OOB slot whose
  value is a valid physical page number gives a user mapping of that physical page.

This is a strong primitive **if** the index can be driven out of range.

---

## 5. Gates: why WebContent cannot reach it

1. **No type-0x0b object from `blockpool_open`.** It creates a `bpoolfd` (a
   `/dev`-style file with bpool ops), not a vm_object and not a mapping. Its fileops
   table has no mmap entry, so `mmap(fd)` cannot create an entry.
2. **Only `mmap_dmem` (0x274) maps type-0x0b container objects.** It is the only
   user-reachable caller that inserts a mapping for the DMEM container object
   (`0xffffffff805d3e70`, object from container descriptor `+0x40`,
   `FUN_804ce200` = vm_object_reference).
3. **`mmap_dmem` rejects nonsecure WebCore by authid.**
   `0xffffffff80ce2a90` first calls `FUN_80811530(proc)` then `FUN_80811260(proc)`
   (`0xffffffff80811260`, compares `proc+0x58` against the authid whitelist
   `0x4800000000xxxxxx`); on failure it prints
   `"[KERNEL] nonsecure WebCore process can't map DMEM.\n"` (string
   `0xffffffff815ace67`) and returns `EPERM` (1).
4. **No credential check inside the five handlers.** Verified by call-graph: open
   only calls `malloc/fd_alloc/fd_install`; map/unmap call `vm_map_lock`,
   `vm_map_lookup_entry`, `FUN_80bbae30`, and the cores; batch adds `copyin/copyout`;
   move adds the move core. No `cap_check`, no `priv_check`, no authid test.
5. **No object-ownership check either.** `obj+0x158` (creating proc) and the
   container index are never compared to the caller. A process that *does* hold a
   type-0x0b mapping can map/unmap any page in that object regardless of who created
   it or which container/offset it belongs to.

Consequence: from WebContent, `map/unmap/batch/move` all return `EINVAL` at the
`obj->type != 0x0b` check. The OOB needs one of:
(a) a DMEM-capable process (authid), or
(b) inheritance of a type-0x0b entry through `fork`/`clone` from such a process, or
(c) an independent bug that plants an entry with a type-0x0b object in WebContent's
map.

---

## 6. Minimal safe hardware probe (one run)

Goal: prove the ABI/reachability and prove the gate, without attempting the OOB.
Run in the normal `libkernel_web` payload harness (`{address, args, tag}` form, as in
`document/en/ps5/src/poc/payload.probe64.js`).

```c
/* helpers: syscall stubs from LIBKERNEL_WEB_STUBS */
mmap   = S(0x1d450);   /* 477 */
close  = S(0x1c500);   /* 6   */
bp_open  = S(0x1ba70); /* 653 */
bp_map   = S(0x1b810); /* 654 */
bp_unmap = S(0x1d2b0); /* 655 */
bp_batch = S(0x1bf50); /* 657 */
bp_move  = S(0x1d530); /* 673 */
mmap_dmem= ...         /* syscall 0x274 stub from the table */
```

Stage 0 — scratch mapping (safe):

```c
p = mmap(NULL, 0x30000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0);
a = (p + 0xffff) & ~0xffff;          /* 64-KiB aligned inside the mapping */
/* [a, a+0x20000) is inside [p, p+0x30000) */
```

Stage 1 — open:

```c
fd = bp_open(0);                      /* expect >= 0; errno EINVAL/EMFILE otherwise */
```

Stage 2 — four calls on a plain anonymous mapping. Each must be rejected at the
object-type check (`EINVAL`, errno 22):

```c
bp_map  (a, 0x10000, 0, 0, 0);
bp_unmap(a, 0x10000, 0);
/* desc at a+0x10000, writable: */
d.op=1; d.pad=0; d.addr=a; d.len=0x10000; d.mode=0; d.prot=0;
bp_batch(d, 1, &out, 0);              /* expect EINVAL, out==0 */
bp_move (a, a+0x10000, 0x10000, 0);   /* expect EINVAL */
if (fd >= 0) close(fd);
```

Stage 3 — the gate (the actual result):

```c
r = mmap_dmem(NULL, 0x10000, -1 /* current container */, 0, 0, 0);
/* 0x80ce2a90: expect -1 / EPERM(1) in a nonsecure WebContent process,
   and "nonsecure WebCore process can't map DMEM" in klog.
   Any other value (especially 0) means the gate is bypassable. */
```

Expected table:

| call | expected | meaning |
|---|---|---|
| `bp_open(0)` | fd ≥ 0 (or EMFILE 24 if ptype quota exhausted) | handler reachable, no cred check |
| `bp_map(...)` on anon | -1 / EINVAL 22 | type-0x0b gate works |
| `bp_unmap(...)` | -1 / EINVAL 22 | same |
| `bp_batch(...)` | -1 / EINVAL 22, out=0 | same, copyin/copyout path exercised |
| `bp_move(...)` | -1 / EINVAL 22 | same |
| `mmap_dmem(...)` | -1 / EPERM 1 | WebContent authid gate confirmed |

Failure/positive signals to record:

* **Any blockpool op returns 0 on an anon mapping** → the type check is not what we
  think (or `obj->type` for anon is 0xb); do not proceed to OOB without a new static
  pass.
* **`bp_open` returns -1 with errno 22** → flag validation/ABI mismatch.
* **`bp_open` panics / hangs** → `proc->p_dmem_container == -1` and the NULL
  dereference in `container_descriptor(-1, 0)`; treat as "not safely callable in this
  process" rather than an OOB result.
* **`mmap_dmem` returns 0** → gate bypass; this is the only result that would justify
  a second boot for a guarded OOB attempt.

Do **not** in this run call `bp_map` on a DMEM range, or with a length beyond the
mapping, or with a nonzero `entry->offset` candidate. Those are the OOB paths.

---

## 7. Ranked verdict

| # | Claim | Status | Severity |
|---:|---|---|---|
| 1 | `map/unmap/batch/move` index `obj+0x160/0x190` with a VA-derived index bounded only by the `vm_map_entry`, never by `obj->size`; `entry->offset` ignored; no ownership check | **verified by instruction** | kernel heap OOB read + bitmap RMW + page-array write + physical page free — **but only with a type-0x0b entry** |
| 2 | WebContent can create a type-0x0b entry | **no**: `blockpool_open` yields no object; only `mmap_dmem` does, and it rejects nonsecure WebCore authid | kills the WebContent chain |
| 3 | Wrong-page map/unmap for nonzero container offset (offset ignored) | **verified logic bug**; deterministic for any DMEM process using `mmap_dmem(offset!=0)` + `blockpool_map` | cross-page/cross-mapping aliasing and wrong-page free inside the same container; medium |
| 4 | `blockpool_open` reachable without credentials; per-`ptype` fd quota only; `ptype<0` bypasses quota; `ptype` indexes `0x83de5e90/0x83de5ec0` unchecked | **verified** | resource leak/DoS (low); wild array access only if `ptype` is settable to a huge value by another bug |
| 5 | `blockpool_batch` stale first-entry bounds for later descriptors | **verified** but still bounded by entry 0's length | logic bug, no extra reach |
| 6 | OOB reachable from WebContent | **no** | not worth a WebContent boot |

**Recommendation.** Do not spend a boot on the OOB from WebContent; spend one boot on
the §6 probe only to (a) confirm `blockpool_open` succeeds in WebContent and (b)
confirm `mmap_dmem` returns `EPERM`. If a DMEM-capable execution context (game/app
process, or a WebContent process that inherits a DMEM mapping) is available, the
worthwhile target is the **offset-ignored wrong-page path** (rank 3): map a DMEM
range at offset `O != 0`, then `blockpool_unmap` it and observe whether container
pages `[0, len)` are freed/reallocated — that needs no array overflow and is
deterministic. The array-overflow path (rank 1) additionally needs a container whose
object is smaller than the requested mapping, which should be checked against
`dm_resize_segment` / `blockpool_recreate` before attempting.

---

## 8. Evidence index

| Item | Address |
|---|---|
| `blockpool_open` | `0xffffffff80bb5eb0` |
| `blockpool_map` | `0xffffffff80bb7700` |
| map index math | `0xffffffff80bb78a2` (`sub`), `0xffffffff80bb78a5` (`shr 16`) |
| map core | `0xffffffff80bb7930` |
| OOB page-array read | `0xffffffff80bb7a50` |
| OOB bitmap RMW | `0xffffffff80bb7c9c` |
| OOB page-array write | `0xffffffff80bb7ccc` |
| `blockpool_unmap` | `0xffffffff80bb7fa0` |
| unmap index math | `0xffffffff80bb8082/8085/808c/808f` |
| unmap core / free | `0xffffffff80bb6400` → `0xffffffff80afdc50` |
| `blockpool_batch` | `0xffffffff80bb80d0` |
| batch map helper / bounds | `0xffffffff80bb83f0` (`0xffffffff80bb842a-844b`) |
| `blockpool_move` | `0xffffffff80bb9400` |
| move index math | `0xffffffff80bb952a/9538/953f/9543` |
| move core | `0xffffffff80bb9580` |
| pager alloc (object create) | `0xffffffff80bb5750` |
| array sizing | `0xffffffff80bb5802-0x80bb5826` |
| object/type init | `0xffffffff80bb5970` → `0xffffffff8066a440` |
| pager terminate | `0xffffffff80bb5a40` |
| pager ops table | `0xffffffff827a04f0` |
| `pagers[11]` | `0xffffffff81d03e58` |
| `vm_pager_allocate` | `0xffffffff80666360` |
| container descriptor base | `0xffffffff83710e50` |
| `mmap_dmem` | `0xffffffff80ce2a90` |
| DMEM insert | `0xffffffff805d3e70` |
| WebCore authid test | `0xffffffff80811260` |
| WebCore denial string | `0xffffffff815ace67` |
| bpoolfd fileops | `0xffffffff827a0638` |
