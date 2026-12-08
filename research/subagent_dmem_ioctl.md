# `/dev/dmem%d` ioctl surface — full map (PS5 14.00, retail)

Subagent report. Scope: decompile `dmem` `d_ioctl` (`0xffffffff805da790`) and every
callee, decode all `_IOC` constants, and decide what is reachable from WebContent
given the already-confirmed gate pass (`open("/dev/dmem0/1/2")` OK,
`ioctl(fd, 0x4008800a, &u64) == 0`, probe215).

All addresses are kernel VAs of `dump/kernel_1400/kernel_1400.elf`
(text `0xffffffff80210000`, `VA->file = VA - 0xffffffff80210000 + 0x10000`).
Decompiler output used below is in `research/.tmp_decomp/a_dmem_ioctl{1..8}.txt`
(produced from the Ghidra project copy in `/tmp/opencode/dmemproj`).

---

## 0. TL;DR

* The handler is a ~2.5 KB dispatcher over **28 handled `_IOC` commands**
  (group byte `0x80`, Sony's dmem group). It is a **DMEM range allocator / ACL /
  query API**, not a `read`/`write`/`mmap` API.
* **No command produces a user mapping of DMEM without a credential check.**
  The only two mapping commands are `0xc0208024` (blocked by the `0x80811260`
  WebContent authid deny-list) and `0xc030801e` (needs unit 4 **and**
  `cred+0x60 bit 62` / `proc+0x588 bit 0x10`).
* `0xc0288010/0xc0288011/0xc0288001/0xc028801b/0xc028801c/0xc0308020` allocate a
  DMEM **range** and return a **DMEM address** (container-0 allocations are
  `0x2000000000`-based physical/DMEM addresses). They return no user VA and do
  not map anything.
* Protection/ownership commands only work on **segments the caller already
  owns** (`FUN_805db680`, `FUN_805ce310` compare `segment+0x20` against the
  caller's per-container ACL object). There is no retag-another-process path.
* I found **no unchecked user length/pointer/index that yields a kernel write**.
  The one user pointer (`0x80288012`, out-pointer at `buf+0x18`) is a bounded
  `copyout` of ≤0x18 bytes. All indices are bounds-checked.
* Two reachable **kernel-panic** bugs exist, no privilege needed:
  1. `0x80108002` / `0x80108015` with `q0` in `0x2528000000..0x2557ffffff`
     computes an **out-of-bounds container index 5..11** and dereferences
     bogus container fields (`0x805dac0e..0x805dac22`). NULL/wild deref → panic.
  2. `0xc018800c` calls `dmem_ops[0x38]`, which is **NULL** in the image
     (`0xffffffff81cd6400+0x38`); the CFI check fails → panic.
* **Everything dangerous (self-map of DMEM, KVA leak, cross-process vm_map
  delete, segment control-count manipulation) hinges on one bit:**
  `cred+0x60 bit 62` (`FUN_80810f20`). probe215 passed the gate on dmem0, which
  is explained if either `p_dmem_container == 0` (most likely) **or** bit 62 is
  set. §7 gives a zero-side-effect probe that distinguishes the two. If bit 62
  is set, `0xc030801e` is a direct "map arbitrary DMEM into my address space"
  primitive and the surface becomes a physical R/W primitive.

---

## 1. Gate and calling convention

`sys_ioctl` (`0xffffffff806f59a0`) is the generic FreeBSD-style wrapper:

* `size = (cmd >> 16) & 0x1fff`
* `_IOC_IN` (`0x80000000`) → `copyin(udata, kbuf, size)`
* `_IOC_OUT` (`0x40000000`) → `bzero(kbuf, size)` before the call, and
  `copyout(kbuf, udata, size)` after a `0` return.
* Buffers ≤0x80 bytes live on the ioctl stack (`local_b8[32]` u32 = 0x80 bytes).

`d_ioctl` is `FUN_805da790(dev, cmd, data, fflag, td)`:

```
805da7a4  mov rdi,[r8+0x140]      ; td->td_ucred
805da7b4  call 808114f0           ; deny flag A (+0x6f&0x40 && +0x82&0x80) -> return 1
805da7ce  call 80811530           ; deny flag B (+0x6f&0x40 && +0x82&0x40) -> return 1
805da7db  call 805db210           ; dev unit -> container index
805da7e6  cmp eax,4               ; unit 4 -> always allowed
805da7ef  cmp r12d,[proc+0x5c4]   ; unit == p_dmem_container -> allowed
805da7ff  call 80810f20           ; else cred+0x60 bit62 -> allowed
805da80c  test byte [proc+0x588],0x10 ; else proc flag -> allowed
805da813  ...                      ; else return 1
```

Device → container (`FUN_805db210`, `0x805db210`):

| minor | unit returned |
|---|---|
| `/dev/dmem0` | `0` |
| `/dev/dmem1` | `DAT_ffffffff83710e48` (dynamic global; `-1` → panic, `0` → container 0) |
| `/dev/dmem2` | `4` (hard-coded) |

**Extra gate** (`0x805da819..0x805da852`): for
`cmd - 0xc0288010 < 0xd`, mask `0x1801` selects commands
**`0xc0288010`, `0xc028801b`, `0xc028801c`**; these additionally require
`FUN_80810f20(cred) != 0 || (proc+0x588 & 0x10) != 0`, else return `1` (EPERM).
`0xc0288011` and `0xc0288001` are **not** in that set.

`0x80811260` (`dmem` WebContent deny-list) is a separate predicate on
`cred+0x58` (authid): a range mask `0xe001` plus the exact value
`0x4800000000001010`. It is called by `0xc0208024` **before** anything else and
returns `1`.

`/dev/dmem2` (unit 4) always passes the *main* gate, but its two special
commands (`0x8018801f`, `0xc030801e`) re-check `FUN_80810f20` themselves, so unit
4 alone does not grant them.

---

## 2. Container model (needed to read the return values)

Five containers, array base `0xffffffff83710e50`, stride `0x138` (index 0..4).
Each container:

| off | meaning |
|---|---|
| `+0x18` | mutex |
| `+0x28` | hash table pointer (ACL lookup by `pid & mask`) |
| `+0x30` | list head (range descriptors, 0x58-byte objects) |
| `+0x48` | splay-tree root of DMEM segments (key = start address) |
| `+0x70` | pid mask |
| `+0x84/+0x88` | fragmentation counters |
| `+0x8c..0x8f` | lock/refcount/region-count bytes |
| `+0x98` | per-region array: base (stride 0x20) |
| `+0xa0` | per-region array: **kernel VA** of the region |
| `+0xa8` | per-region array: size |

`FUN_805cbfc0(container, off)` = `(off - base[i]) + kva[i]` for the region
containing `off`; it is the DMEM-offset→kernel-VA converter (and panics if the
offset is outside every region). That is the function that makes
`0x80288012` case 3 a KVA leak.

Physical placement (`FUN_805cd590`):

```
base = 0x2000000000 + FUN_80c18f10(2)     ; physical DMEM aperture
limit= base + FUN_80c18f10(6)
FUN_805cc260(unit=0, 0, sec=2, proc, base, limit, size, align, type, secure<<30, &out)
```

so container 0 allocations are **DMEM physical addresses around
`0x2000000000`**. Containers 1..4 additionally have a **user/DMEM VA window**
`0x2500000000 + c*0x8000000` (128 MB per container), used by the fixed-window
allocator `0xc028801b/1c` (`0x805da9b9..0x805da9cf`: `c<<27 + 0x2500000000`,
length `0x4400000`).

Segment object (0x78+ bytes, `FUN_805cc260` fill): `+0x20` owner ACL pointer,
`+0x28` next, `+0x48` start, `+0x50` end, `+0x58` remaining tail, `+0x69` type
(`-2` free, `-1` reserved, 0..0x14 allocated), `+0x6a` prot, `+0x6b` control
count, `+0x6c` free-pending, `+0x6e` subtype, `+0x70` sub-container,
`+0x78` backtrace.

---

## 3. Command table (all dispatch entries found)

Decode: `dir` bits 30/31 (`0x40`=OUT, `0x80`=IN, `0xc0`=RW), `size` = bits
16..29, type = `0x80`, nr = low byte. `errno` values are the kernel's returns
(`1`=EPERM, `2`=ENOENT, `3`=ESRCH, `9`=EBADF, `0xc`=ENOMEM, `0x10`=EBUSY,
`0x13`=ENODEV, `0x16`=EINVAL, `0x19`=ENOTTY, `0x2d`=EOPNOTSUPP;
`0x23` is used for "no space/too fragmented", treated here as `ENOSPC`-class).

### 3.1 Queries / out-only

| cmd | dir/size | handler | gate | what it does | output |
|---|---|---|---|---|---|
| `0x40048023` | OUT 4 | `805dbe20` | main | waits for a free "aod" slot in the caller's per-container ACL array (`FUN_805cc050(...,1)`, entry state byte `+0x51==1`); blocks on `container+0x34`/"aodwait" if none | `*(int*)buf` = 1-based slot index, or `9` |
| `0x4008800a` | OUT 8 | `805cdca0` (→ container redirect loop) | main | returns `container+0xa8` of the resolved container = **size of region 0** | `*(u64*)buf`; container 0 returned **0** on probe215 |
| `0xc0108026` | RW 0x10 | `805dc080` | main | index `q0.lo` (1..count, `q0.hi` must be 0) into the ACL array; returns `entry+0x38` with bit 63 masked off | `q1 = value` |
| `0xc018801d` | RW 0x18 | `805d1f20` | main | index `q2` (1..0x30) into two BSS tables; also pokes container holder refcount | `q0 = A[idx-1]` (`0xffffffff837114b0`), `q1 = B[idx-1]` (`0xffffffff83711630`) |
| `0xc0208004` | RW 0x20 | `805db2c0` | main; caller must own the segment (`FUN_805cc050(...,0)`) unless cred bit 62 | find segment containing `q0` | `q1=start`, `q2=end`, `q3.lo=type` (`*(int*)&buf[0x18]`) |
| `0xc0208016` | RW 0x20 | `805cfc60` | main | find a free extent: `q0`=minimum start (abs), `q1`=limit (abs), `q2`=alignment (power of 2, ≥0x4000 used) | `q0`=aligned start, `q3`=length; `0xc` if none |
| `0x80288012` | IN 0x28 | `805cf4f0` | main (+priv for some flags) | segment metadata query; **performs its own `copyout`** to user `q3` of `min(q4, 0x18)` bytes | see §5 |

### 3.2 Allocators (return a DMEM address, no mapping)

| cmd | dir/size | handler | gate | semantics |
|---|---|---|---|---|
| `0xc0288001` | RW 0x28 | common tail → `805cc260` | main only | allocate with caller `q0`=hint, `q1`=limit, `q2`=size, `q3`=align, `q4.lo`=type (unit 0 overrides `q0/q1` to the physical aperture if `q0 < 0x1000000000`) |
| `0xc0288010` | RW 0x28 | common tail, `local_38=DAT_83710e48` | **+priv** | allocate from the global "default" container (`DAT_83710e48`, set by graphics drivers); `0` container id → `2` |
| `0xc0288011` | RW 0x28 | `805daee8` (LAB_805daf0c) → `805cc260` | main only | allocate from the **fd's** container. units 1..3: `q0=0`, `q1=container+0xa8`; unit 0: `q0/q1` forced to `0x2000000000(+0x600000)..`; unit 4: full caller control of `q0/q1` |
| `0xc028801b` | RW 0x28 | `805da9a8..0x805daa11` | **+priv** | allocate at `0x2500000000 + c*0x8000000`, limit `+0x4400000` (`c = DAT_83710e48`) |
| `0xc028801c` | RW 0x28 | same | **+priv** | same as `1b` |
| `0xc0308020` | RW 0x30 | common tail, `bVar3=true` | main only | allocate with extra flag word `q5`; `q4.lo`=type, `q4.hi`=subtype (unit 4 allows subtype 1..0x30), `q5` high bits request "secure" allocation |

Allocator validation (`FUN_805cc260`, `0x805cc260`):

```
size (param_7) >= 1, hint/limit non-negative
align (param_8) power-of-two, (align|size) & 0x3fff == 0, align >= 0
type 0..0x14 (or negative with low flag bits 0)
limit <= 0x5000000000, limit >= size, limit > hint, limit-size >= hint
overflow of limit+align-1 caught -> 0x23
```

Return: `0` and `*(u64*)buf = allocated start` (copied out because the commands
are `_IOC_IN|_IOC_OUT`). The value is a **DMEM address**: `0x2000000000`-based
for container 0, `0x2500000000 + c*0x8000000`-based for the fixed-window paths,
or a container-relative offset for units 1..3.

### 3.3 Protection / ownership / release

| cmd | dir/size | handler | gate | semantics |
|---|---|---|---|---|
| `0xc018800d` | RW 0x18 | `805db680` | **+priv** | set protection byte (`q2.lo` 0..4) on every segment in `[q0, q0+q1)`; enforces `segment+0x20 == caller ACL` |
| `0xc018800e` | RW 0x18 | `805cefe0` | **+priv** | "dmem_control_release": increment/decrement `segment+0x6b` control count and possibly free the range (`q2.lo` 0/1). **No ownership check**; underflow/overflow explicitly panics |
| `0xc018800f` | RW 0x18 | `805ce310` | main only | `dmem_set_pid_and_prot`: reassign owner ACL to `pid = q2.lo` and prot `q2.hi` on `[q0, q0+q1)`; only segments whose `+0x20 == caller ACL` |
| `0x80048022` | IN 4 | `805d2d80` | main | release ACL/aod entry by 1-based index; `EBUSY` if in use, may block |

### 3.4 Mapping / address-space operations

| cmd | dir/size | handler | gate | semantics |
|---|---|---|---|---|
| `0xc0208021` | RW 0x20 | `805d2980` | main; container index must be **1..3** (else `0x2d`) | register a range descriptor `[q0,q1)` (`q2` must be exactly `0x10000`, `q3.lo` must be 0); allocates a 0x58 object and links it into `container+0x30`; returns 1-based handle at `buf+0x1c` |
| `0xc0208024` | RW 0x20 | `805d34d0` | **`0x80811260` deny-list first** → WebContent gets `1` | map a registered range into the **caller's** vm_map at `q0` (VA), length `q1`, prot `q2.lo`, flags `q2.hi`/`q3.lo`, handle `q3.hi`; writes adjusted VA back to `q0` |
| `0xc030801e` | RW 0x30 | `805dba20` | unit 4 **and** `FUN_80810f20`/proc flag | map DMEM `[q0, q0+q2)` into process `q4.lo` at VA `q1` (0 → kernel picks `0x880000000`), prot `q3`, optional name string at `q5` (≤0x20, `copyinstr`) |
| `0x80108002` | IN 0x10 | `805cd840` | main | fixed-address DMEM segment manipulation at `q0`/length `q1`; if `q0` ∈ `0x2500000000..0x2557ffffff` the **container index is derived from the VA** (`(q0-0x2500000000)>>27`). Installs no PTEs |
| `0x80108015` | IN 0x10 | `805cd840` | main | same, strict variant (`flag 0` vs `flag 2`) |
| `0x80188008` | IN 0x18 | `805db560` | main | calls `dmem_ops[0x30]` = `0xffffffff804737a0` → `FUN_804dde80` which just returns `0x13` (ENODEV); validates `q0 ∈ [0x1000000000, 0xfc00000000)`, `q1` aligned, `q2 < 3` |
| `0x8018801f` | IN 0x18 | `805dbcb0` | unit 4 **and** `FUN_80810f20`/proc flag | `vm_map_delete(q0+q1)` on the vmspace of `pid = q2.lo` — arbitrary-pid address-space teardown |
| `0x80188025` | IN 0x18 | `805dbfd0` | main | `vm_map_remove(q0, q0+q1)` on the **caller's** vmspace (self-unmap); `q2` ignored |
| `0x80108017` | IN 0x10 | `805fd7b0` | main | **dead**: `panic("old trace memory facility has been removed")` |
| `0xc018800c` | RW 0x18 | `805db610` | main | calls `dmem_ops[0x38]` (`0xffffffff81cd6438`) which is **NULL**; CFI check fails → panic |
| `0xc010801a` | RW 0x10 | `805d01e0` | main + `proc+0x5d0 <= 1` + unit **1..3** | `dmem_resize_segment`: trim/free the container's region table from offset `q0` (`q1` must be 0); `0x2d` for unit 0/4 |
| `0xc0188010..0xc018801c` | — | — | — | jump-table entries that fall through with no handler → return `0x16` (EINVAL) |

`0x80048022`/`0x40048023`/`0xc0108026` form a coherent "aod slot" API over the
per-container ACL array; they are not general DMEM access.

---

## 4. Answers to the specific questions

### 4.1 Range allocator/query commands

* **`0xc0208004` is a query, not an allocator.** It returns the start, end and
  type of the segment containing `q0` (after an ownership check). It allocates
  nothing.
* **`0xc0288010`, `0xc0288011`, `0xc0288001`, `0xc028801b/1c`, `0xc0308020`
  allocate a DMEM segment.** They return a *DMEM address* in `q0`:
  * container 0 (`/dev/dmem0`): `0x2000000000 + napr(2)`-based physical/DMEM
    address (`FUN_805cd590`), e.g. `0x2000xxxxxx`;
  * fixed-window paths (`0xc028801b/1c`, privileged): `0x2500000000 + c*0x8000000`;
  * units 1..3 via `0xc0288011`: `q0`/`q1` are forced to `0` and region-0 size;
    this assumes the container's tree keys start at 0, which is **unverified**
    for the containers that use the `0x2500000000` VA window;
  * unit 4 via `0xc0288011`: caller-specified `q0/q1` range.
  **No user VA is returned, and no PTE is installed.**
* Limits: size > 0 and multiple of `0x4000`; alignment a power of two and
  multiple of `0x4000`; `hint ≤ limit`, `size ≤ limit`, `limit ≤ 0x5000000000`;
  type `0..0x14` (special negative types/secure flag exist); container must be
  non-empty (the splay-tree root must exist; an empty container causes a NULL
  deref in `FUN_805cc8f0`).
* `0xc0288011`, `0xc0288001` and `0xc0308020` are reachable **without** cred
  bit 62. `0xc0288010/1b/1c` return `1` (EPERM) without it.

### 4.2 Ownership/protection commands

* `0xc018800d` (set prot) and `0xc018800f` (set pid+prot) both walk the DMEM
  tree and compare `segment+0x20` with `FUN_805cc050(curproc, container, 1)`.
  Only segments already owned by the caller are touched; different owners give
  `EINVAL`/`ENOENT`. They **cannot** retag another process's range.
* `0xc018800d/e` additionally require `cred+0x60 bit 62` / proc flag `0x10`.
  `0xc018800f` does not, but it is still restricted to owned segments (it can
  only *give away* your own range to another pid, not steal one).
* `0xc018800e` has **no ownership check** in the release loop, but is
  privilege-gated; with the bit set it could decrement/increment another
  segment's control count (underflow/overflow paths call `panic` explicitly:
  `"DMEM release control count underflow/overflow"`).
* `0xc0208021` creates a *new* range descriptor for an arbitrary `[q0,q1)` with
  no ownership or container-bounds check, but it only creates a descriptor; it
  does not modify an existing segment.

### 4.3 User mapping / direct read-write

**No unprivileged command maps DMEM or gives a directly readable/writable
window.**

* `0xc0208024` is the ioctl-side `mmap_dmem`: it maps a registered range into
  the caller's vm_map, but `FUN_80811260` runs first and returns `1` for the
  WebContent authid (the same predicate that denies `mmap_dmem` and
  `dmem/cnt`'s `d_mmap`). WebContent gets EPERM before any vm_map work.
* `0xc030801e` is a second mapper (`FUN_80cdf200` on `pid`'s vmspace, object
  `DAT_83711368`) with a `copyinstr` of a ≤0x20 name. It requires **unit 4**
  (`/dev/dmem2`) **and** `cred+0x60 bit 62`/proc flag. Without the bit it
  returns `0x19` (ENOTTY). With the bit it maps `q0` (DMEM offset) at user VA
  `q1` of process `q4` — including the caller's own pid.
* `0x80108002/15` do not call `vm_map_find`/`vm_map_insert` and install no
  PTEs. They operate on the DMEM segment splay tree at a caller-supplied
  address (the `0x2500000000` window is the DMEM VA alias used to pick the
  container); `FUN_805d8590` only walks existing vm_map entries to check for
  live mappings.
* `0x80288012` copies only *metadata* (start/end/type/ACL fields) to a user
  pointer, ≤0x18 bytes. Case 3 (flags `0x20000000..0x3fffffff`) returns
  `FUN_805cbfc0()` — a **kernel VA** — but that case requires cred bit 62.
* For container 0 the allocator's return value is a physical/DMEM address that
  could in principle be fed to a separate phys-map lane (`blockpool`,
  `physhm`, `mmap_dmem`), but those lanes are independently gated (not part of
  this ioctl surface).

### 4.4 Unchecked length/pointer/index

* The only user pointer in the whole dispatcher is `0x80288012`'s `q3`
  (out-pointer). `FUN_805cf4f0` clamps the length to `min(q4, 0x18)` and uses
  `copyout` (`FUN_80460e00`), so it cannot write kernel memory; it is a
  user-address write bounded to 24 bytes.
* All indices are checked: `0x80048022` (`idx-1 < count`), `0xc0108026`
  (`idx-1 < count`), `0xc018801d` (`1..0x30`), `0xc0208024` (`handle-1 < count`).
* All lengths/alignments in alloc/prot/map paths are validated (0x4000
  alignment, bounds against `vm_map->min/max` or the container tree).
* **One real OOB index**: `0x80108002/15` derive the container index from the
  user VA (`0x805dac0e..0x805dac22`):
  `idx = ((va - 0x2500000000) >> 27)`, accepted for
  `va - 0x2500000000 < 0x58000001` → `idx` 0..11, but only containers **0..4**
  exist (array ends at `0xffffffff83711468`, the DMEM uma-zone pointer). `idx`
  5..11 indexes into unrelated BSS and `FUN_805cc050` dereferences a bogus
  `container+0x28` (usually NULL) → kernel panic. This is a reachable DoS, not
  a controlled write (the fake container fields are static BSS: zone pointer,
  range-lock/start/end, table A).
* `0x8018801f` does an unbounded-by-privilege `pfind(pid)` + `vm_map_delete`
  on the target's vmspace (priv-gated only).
* `0xc0208021` accepts an arbitrary huge `[q0,q1)` (only alignment checked) and
  allocates a descriptor; unbounded registration is a resource-exhaustion DoS,
  not memory corruption.

**Verdict:** with the observed gate (container match, no cred bit 62) the
reachable surface is memory-safe. It is an allocator/query/ACL API with no
kernel write and no mapping. The only defects reachable without the privilege
bit are two kernel-panic DoS bugs (`0x80108002/15` OOB container index,
`0xc018800c` NULL ops call).

---

## 5. `0x80288012` ABI (the only in-handler copyout)

Struct (0x28, `_IOC_IN` only):

```
struct dmem_query {
    u32 rsvd;       // +0x00  ignored
    u32 flags;      // +0x04  selector, see below
    u64 count;      // +0x08  ACL index for case 2, else must be 0
    u64 offset;     // +0x10  DMEM offset to look up
    u64 out_ptr;    // +0x18  USER pointer for the handler's own copyout
    u64 out_len;    // +0x20  max bytes to copy (clamped to 0x18)
};
```

Selector (`flags`):

| flags | case | priv? | output (copied to `out_ptr`, length) |
|---|---|---|---|
| 0 (or 1) | 0 | no; `count==0` | `{u64 start; u64 end; u32 type; u32 0}` (0x18) |
| `0x10000000` | 4 | no; unit must be 4; `count==0` | `{u64 start; u64 end; u32 type; u32 subtype}` (0x18) |
| `0x80000000` | 1 | yes; `count==0` | `{u32 pid; u32 prot; u64 acl_count; u32 flags; u32 0}` (0x18) |
| `0x40000000..` | 2 | yes | ACL entry `count` (1-based): `{u32 entry[+0x10]; u32 0x10; u32 pid; u32 entry[+0x30]}` (0x10) |
| `0x20000000..0x3fffffff` | 3 | yes; `count==0` | `{u64 kernel_va}` (**KVA leak**) |

The output buffer is `bzero`'d (`FUN_80460c20(&local_50,0x18)`) before filling,
so there is no uninitialized-stack leak.

---

## 6. What probe215 actually proved, and what it did not

probe215 opened `dmem0/1/2` (fds 5/8/9) and issued `0x4008800a` on **dmem0**
(fd 5), getting `0` with out value `0x0`.

That proves only:
* deny flags A/B clear (`808114f0`/`80811530` == 0) — open and ioctl were not
  rejected by them;
* the *main* gate passed for unit 0, i.e. **either** `p_dmem_container == 0`
  **or** `cred+0x60 bit 62` is set **or** `proc+0x588 bit 0x10` is set;
* `container+0xa8` (region-0 size) is 0 for whatever container dmem0 resolved
  to (the value is not a capacity; container 0's tree is seeded independently
  at `0x2000000000`).

It does **not** prove the allocator works, the container tree is non-empty, or
which privilege path was taken. That is what §7 resolves.

---

## 7. Ranked probe shortlist

All structs are little-endian; pass a user pointer as the ioctl 3rd argument.
Expected return is the ioctl return (rax); "out" is the buffer after the call.
Buffer sizes below are the `_IOC` sizes (`0x10`, `0x18`, `0x20`, `0x28`, `0x30`).
Use `/dev/dmem2` for the unit-4 tests, `/dev/dmem0` for container-0 tests.

### P1 (do this first) — privilege discriminator, zero side effects

**P1a** `ioctl(fd_dmem2, 0xc030801e, buf[0x30])`, buf all zero
(`{dmem_off=0, user_va=0, size=0, prot=0, flags=0, pid=0, pad=0, name=0}`).

* Handler path: unit 4 → `FUN_805dba20`; `FUN_80810f20` is checked first.
* `size == 0` makes `uVar2 != 0` fail, so even a privileged caller does no
  mapping.
* **Expected:** `0x19` (25, ENOTTY) ⇒ **no cred bit 62** — the surface is
  memory-safe; or `0x16` (22, EINVAL) ⇒ **cred bit 62 / proc flag 0x10 is
  set** — go to P5b/P6 immediately.

**P1b** cross-check `ioctl(fd_dmem2, 0xc0288010, buf[0x28])` with
`{0,0,0,0,0}` (5 qwords, size 0).

* `1` ⇒ unprivileged; `2` ⇒ privileged but `DAT_83710e48 == 0`;
  `0x16` ⇒ privileged and a default container exists. Both non-1 mean
  privileged. `size == 0` fails before any tree access, so this is safe even on
  an empty container.

### P2 — container inventory (read-only, but tree must exist)

* `ioctl(fd_dmem0, 0x4008800a, out8)` → expect `0`, value 0 (already known).
* `ioctl(fd_dmem2, 0x4008800a, out8)` → if value ≠ 0, container 4 has a region
  table; if 0, treat container 4's tree as empty and **skip P2b on dmem2**.
* **P2b** `ioctl(fd_dmem0, 0xc0208016, buf[0x20])` with
  `{q0=0, q1=0x5000000000, q2=0x4000, q3=0}`.
  * Expected `0`, `q0` = free start, `q3` = free length (container 0's seeded
    tree spans `0x2000000000..`).
  * Risk: if the container's splay root is NULL, `FUN_805cc8f0` dereferences it
    and panics. Only run on dmem0 first (container 0 is seeded at boot by
    `FUN_805cd590`); do not run on a container whose `0x4008800a` returned 0.

### P3 — DMEM allocation on container 0 (the useful unprivileged primitive)

`ioctl(fd_dmem0, 0xc0288011, buf[0x28])` with
`{hint=0, limit=0, size=0x4000, align=0x4000, type=0, subtype=0}`.

* Handler: unit 0 → LAB_805daf0c special: `q0` forced to `0x2000000000`
  (because `q3=0x4000 < 0x200000`), `q1 = FUN_80c18f10(2)+0x2000000000`;
  allocator gets `size=0x4000`, `align=0x4000`, `type=0`.
* **Expected:** `0` and `q0` (out offset 0) = a `0x2000000000`-based 0x4000-
  aligned DMEM address, e.g. `0x2000xxxxxx`. This is a **DMEM/physical address
  disclosure and a 16 KB physical allocation** for WebContent.
* If `0` is returned, verify it:
  `ioctl(fd_dmem0, 0xc0208004, buf[0x20])` with `{q0=addr}` → expect `0`,
  `q1=addr`, `q2=addr+0x4000`, `q3=0`.
* Try the fixed-range release `ioctl(fd_dmem0, 0x80108015, buf[0x10])` with
  `{q0=addr, q1=0x4000}`. This is the strict `FUN_805cd840(..., flag=0)` path;
  whether it actually frees the segment (vs. only detaching user mappings) is
  not fully resolved from the decompile, so do not rely on it. If it returns
  non-zero, leave the 16 KB allocated; allocator segments are reclaimed when
  the owning per-container ACL is torn down (process exit).
* If `0x23`/`0x16` is returned, container 0's allocator is not usable and the
  privilege path (P1) decides the rest.

### P4 — table leak (`0xc018801d`, read-only)

For `idx = 1..0x30`:
`ioctl(fd_dmem0, 0xc018801d, buf[0x18])` with `{0,0,idx,0}`.

* Expected `0`; `q0/q1` = `A[idx-1]`/`B[idx-1]` from
  `0xffffffff837114b0`/`0xffffffff83711630`.
* Log every non-zero pair. Values `0x2xxxxxxxxx` indicate reserved DMEM
  physical ranges; values `0xffff8000xxxxxxxx`/`0xffffffff8xxxxxxx` would be
  KVA/physical→KVA leaks. (The tables are zero in the ELF image; they are
  filled at runtime, so this is a genuine runtime-info probe.)
* Low risk: the handler takes container locks and pokes a holder refcount; it
  does not free anything.

### P5 — the mapping attempt (expected to be denied; jackpot if not)

**P5a (unprivileged path)** — needs a container index 1..3:
1. Open `/dev/dmem1` (fd 8). Its unit is `DAT_83710e48`.
   *Note:* if the main gate passed because `p_dmem_container == 0`, then dmem1's
   unit (1..3) fails the main gate and `0xc0208021` is unreachable. P5a is only
   meaningful if `p_dmem_container ∈ 1..3` or P1 shows cred bit 62.
2. `ioctl(fd8, 0xc0208021, buf[0x20])` with
   `{q0=0, q1=0x4000, q2=0x10000, q3=0}` (the registered DMEM range is
   irrelevant for the deny test; `q2` must be exactly `0x10000`, `q3.lo` must
   be 0, and `q0/q1` must be 0x4000-aligned with `q0 <= q1`).
   * `0` ⇒ handle in `q3.hi` (`buf+0x1c`, 1-based).
   * `0x2d` ⇒ dmem1's unit is 0/4; this path is unusable.
3. `ioctl(fd8, 0xc0208024, buf[0x20])` with
   `{q0=<free user VA>, q1=0x4000, q2.lo=3 (RW), q2.hi=0, q3.lo=0,
   q3.hi=<handle>}`.
   * **Expected:** `1` (EPERM) from `FUN_80811260` — same WebContent authid
     deny as `mmap_dmem`.
   * If `0`: the DMEM range is now mapped RW at `q0`; read/write it with
     `read_memory`/`write64`. This is the full physical R/W win.

**P5b (privileged path, only if P1 says bit 62)** —
`ioctl(fd_dmem2, 0xc030801e, buf[0x30])` with
`{dmem_off=<addr from P3 or 0x880000000>, user_va=0, size=0x4000, prot=3,
flags=0, pid=<getpid()>, pad=0, name=0}`.

* `0` ⇒ `q1` (out offset 8) = chosen VA (kernel default `0x880000000`); read it.
  Try `dmem_off = 0x880000000` first (the kernel's own default), then the P3
  address. This maps DMEM into the caller and is a physical R/W primitive.
* `0x19` ⇒ not privileged (contradicts P1; re-check).
* `0x16`/`0xc`/`0xe` ⇒ offset/size/VA invalid; iterate `dmem_off` over the
  P2/P3 range.

### P6 — privileged info leak (only if P1 says bit 62)

`ioctl(fd_dmem2, 0x80288012, buf[0x28])` with
`{rsvd=0, flags=0x20000000, count=0, offset=<a valid DMEM offset>,
out_ptr=<user buffer>, out_len=8}`.

* `0` ⇒ 8 bytes at `out_ptr` = `FUN_805cbfc0(container, offset)`, the **kernel
  VA** of that DMEM page. Use it to locate the DMEM direct map and confirm the
  `0xffff8000_00000000 + phys` relationship.
* Requires a valid segment at `offset` (P3); otherwise `0x16`.

### P7 — self-unmap sanity (optional, unprivileged)

`mmap(0x4000, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON)` to get a scratch
page, then `ioctl(fd_dmem0, 0x80188025, buf[0x18])` with
`{q0=page, q1=0x4000, q2=0}`. Expected `0`; the page is gone. Confirms
`FUN_804dd880` = `vm_map_remove`. Do **not** use another pid with
`0x8018801f` (privileged, and it would unmap someone else's memory).

---

## 8. Do-not-probe list (kernel panic / destructive)

| command | why |
|---|---|
| `0x80108017` | deliberate `panic("old trace memory facility has been removed")` |
| `0xc018800c` | `dmem_ops[0x38]` is NULL (`0xffffffff81cd6438 = 0`); CFI failure → panic |
| `0x80108002` / `0x80108015` with `q0 ∈ 0x2528000000..0x2557ffffff` | OOB container index 5..11; `container+0x28` is static BSS (usually NULL) → NULL deref panic |
| `0x40048023` | blocks on `container+0x34`/"aodwait" until a slot frees; can hang the probe thread forever |
| `0xc010801a` | `dmem_resize_segment`: trims/frees container regions by offset (`ptype ≤ 1`, unit 1..3); destructive, can free other segments in the container |
| `0xc018800e` if privileged | no ownership check; control-count underflow/overflow calls `panic` |
| `0x8018801f` with a foreign pid | `vm_map_delete` on another process's address space; crashes that process |
| `0xc0288010/1b/1c` on an empty container | allocator splays a NULL tree root → panic (use size 0 for the privilege test instead) |

---

## 9. Confidence / open questions

* **High confidence (instruction-level):** gate, extra-privilege mask, command
  dispatch, argument offsets, allocator validation, ownership checks,
  `0x80811260` ordering, OOB container index, NULL ops slot.
* **Medium confidence (semantics):** exact meaning of the 0xa8 "region size"
  for container 0 (it is 0 while the splay tree is seeded at `0x2000000000`);
  whether `0xc0208021`'s handle is the same index space as `0xc0208024`'s
  handle (the code touches `container+0x30` vs `ACL+0x28`; the deny check runs
  first, so WebContent cannot disambiguate it by probing `0xc0208024` — it will
  get `1` regardless). If a privileged lane ever opens, resolve this before
  trusting the pair.
* **Unprobed runtime values:** `DAT_83710e48` (default container id),
  `0xffffffff837114b0/630` tables, `p_dmem_container`, cred bit 62. P1/P2/P4
  are designed to read them.
* The `0x80108002/15` OOB is a genuine reachable kernel DoS from WebContent
  (single ioctl) and should be reported as such even though it is a NULL/wild
  deref, not a controlled write. The fake containers are static BSS; there is
  no user-controlled pointer at `fake+0x28`, so I do not see a path from it to
  code execution.
