# `/dev/sce_zlib` — DMA page-lifetime audit (PS5 14.00, WebContent jail)

**Date:** 2026-12-02
**Target:** retail 14.00 kernel `dump/kernel_1400/kernel_1400.elf`
(text base `0xffffffff80210000`, VA→file = `VA − 0xffffffff80210000 + 0x10000`;
seg2 `0xffffffff80ef0000` @ file `0xcf0000`; seg3 `0xffffffff81c95000` @ file `0x1a95000`).
**Caller model:** WebContent sandbox, uid 1, `is_in_sandbox=1`, no cred bits.
**Scope:** static only. No hardware, no commits, no uploads, no existing file changed.
**Confidence tags:** **[C]** instruction-level confirmed in this image; **[H]** inference;
**[X]** confirmed on hardware in an earlier probe (cited from `host.log` / prior notes).

---

## 0. Answer in one paragraph

**No.** There is no early release. The design does not pin arbitrary user pages at all:
`ioctl(0xc0305a01)` accepts only a user mapping whose `vm_object` carries a Sony
"DMEM object" marker, translates that mapping to the **physical address of a DMEM
carve-out page**, hands the engine a DMAP kernel VA, and holds the mapping with
`vm_map_wire()` from submission until the **completed** job is reaped/disposed.
`munmap()` of the held range cannot free a page: `vm_map_delete()` either waits
(**panics after a timeout** if the wire never drops, `0x804d1439` →
`0x804d19b1`) or calls a `vm_map_entry_unwire` that is a no-op for DMEM objects
(`0x804d5300`), `madvise(MADV_DONTNEED)` is excluded by the object's type flag
(`0x8066bfe0`), and `close()` sleeps until `softc->inflight == 0` before unwiring
(`0x80a98740`). The physical pages are DMEM carve-out memory owned by a
permanently referenced object, so there is no page-allocator lifetime at all. All unwire sites are enumerated in §6 and every one of them runs
either on an error path *before* the engine starts, or *after* the completion
callback `0x80a99130` has put the job on the "done" list. On top of that, the
DMEM-mapping prerequisite is itself denied to WebContent on three independent
paths (§2), so the whole DMA surface is **unreachable** from this jail.

The real defect in this driver is a much milder one: the per-unit `0x7600`-byte job
array is re-initialised by `open()` whenever the "unit initialised" flag is clear,
and `close()` clears that flag on **any** fd of the unit without a per-unit open
refcount (§7). Two fds + close + reopen while a third thread is mid-submit
zeroes a live job struct. That is a hang/panic, not a write primitive, and it also
needs the DMEM gate.

---

## 1. What the node actually is

Node and methods (cdevsw at `0xffffffff82786c70`, name string `0xffffffff814d3fdc` = `"sce_zlib"`):

```
cdevsw+0x00  0x0000000017122009
cdevsw+0x08  0xffffffff814d3fdc      "sce_zlib"
cdevsw+0x10  0xffffffff80474fe0 -> 0x80a98540   d_open
cdevsw+0x18  0xffffffff80474fe8 -> 0x80a98700   d_close
cdevsw+0x38  0xffffffff80474078 -> 0x80a98970   d_ioctl
cdevsw+0x60  0xffffffff804719a0 -> 0x80a990b0   (second submit method, not used by zlib ioctls)
```

Two instances exist, created by the module init `0x80a98010` (**[C]**):

```
0x80a980e4  FUN_808ea5d0(&cdevsw, unit=0, 0,0, 0x1b6, "sce_zlib")      -> /dev/sce_zlib
0x80a9810d  DAT_83d5f090 = softc0
0x80a98139  FUN_808ea5d0(&cdevsw, unit=1, 0,0, 0x180, "sce_zlib_sys")  -> /dev/sce_zlib_sys
```

Only `sce_zlib` is in the jail's devfs (`subagent_device_gates.md` §2), i.e. **unit 0**.

Per-unit softc (0xb0 bytes, `kmem_alloc`, zeroed) — layout taken from init `0x80a98010`:

| off | contents |
|---:|---|
| +0x00 | `struct cdev *` |
| +0x08 | `struct mtx sc_mtx` (init `0x80a9806a`; lock word at +0x20) |
| +0x40 | `struct mtx knl_mtx` (init `0x80a98085`; lock word at +0x58) |
| +0x48 | Sony deferred-work/queue object (`FUN_8051c5f0`) |
| +0x80 | head of "completed jobs" TAILQ |
| +0x88 | tail of that TAILQ |
| +0x90 | head of "free jobs" TAILQ |
| +0x98 | tail of that TAILQ |
| +0xa0 | `u8 flags` — bit 0 = unit initialised |
| +0xa4 | `int inflight` — submitted, not yet completed |
| +0xa8 | `int state` — the ioctl waits while it equals 1; **never written**, stays 0 |

Behind each unit is a **static** array of 64 job slots (**[C]**,
`0x80a985b1..0x80a98687`):

```
base = 0xffffffff83d5f0c0 + unit*0x7600      ; BSS, zeroed
for (i = 0; i < 0x7600; i += 0x1d8) {
    memset(base+i, 0, 0x1d8);
    base[i+0x10] = &LAB_804725d8;   /* jmp 0x80a99130 : completion callback */
    base[i+0x18] = base+i;          /* callback argument (self)            */
    base[i+0x1c0] = softc;
    TAILQ_INSERT_TAIL(&softc->free, base+i, link@+0x1c8);  /* +0x1c8 next, +0x1d0 prev */
}
softc->flags |= 1;
```

`DAT_ffffffff83d5f0b8` holds the current unit's array base (written at
`0x80a98612`, read at `0x80a9862d`). Note there is **no per-job allocation**:
job objects are fixed BSS slots recycled through the free list.

**Correction to the prior note.** `0x80a98540` does not allocate "0x7600 bytes of
per-unit state" and `FUN_8074d560(1,7,…)` is not a bus-DMA tag. It is
`crypt_sched_config(session[engine=1][type=7], slot, mask, timeout)` — it only
writes two fields of the scheduler object (**[C]**, `0x8074d560`):

```
lVar2 = crypto_session[1*11 + 7];
lVar1 = *(u64*)(lVar2 + 0x40);
*(u64*)(lVar1 + 0x40 + slot*8) = (mask & 0xffffffff) / timeout;
*(u32*)(lVar1 + 0x58 + slot*4) = timeout;
```

The sessions are `SceSblC%02X%02X` scheduler kernel threads created by
`schedInitialize` `0x80a7cbd0` (table at `0xffffffff810bd680`, ten entries of
`{u32 engine, u32 type, u64 arg}`; the last is `(1,7)`), filling a 2×11 session
array indexed `engine*11 + type`. So the zlib opcode `0x87030800` (bit31=1,
type=(0x87030800>>24)&0x7f=7) is serviced by **engine 1, type 7 = `SceSblC0107`**.

---

## 2. The buffer prerequisite: a DMEM-object mapping (the real gate)

This is the single most important finding and it invalidates the premise that the
driver "pins user pages".

### 2.1 The translation helper

`0x80a99480` ends with (**[C]**, `0x80a99615..0x80a99698`):

```
entry   = vm_map_lookup_entry(vmspace, start, &entry);          /* 0x804ce9b0 */
object  = entry->object.vm_object;                              /* entry+0x50 */
          /* earlier: if object==0 || !(object->[0xa2] & 1) -> EACCES(-13) */
contidx = dmem_get_container(object);                            /* 0x805cef50 */
container = &DAT_83710e50 + contidx*0x138;                       /* 0x805cc230 */
phys    = dmem_container_offset_to_pa(container, entry_off + (va - entry->start)); /* 0x805cbfc0 */
*out    = 0xffff800000000000 | (DAT_83d89294<<0x27) | (DAT_83d89298<<0x1e) + phys
          + (va & 0x3fff);            /* DMAP KVA of the page, 0x80a99651..0x80a9968e */
```

`dmem_get_container` `0x805cef50` literally **panics** if the marker is absent:

```
805cef50  test byte ptr [rdi+0xa2], 1
805cef57  je   805cef7c            ; -> FUN_80ec4900(0x8d,"dmem_get_container: %p is not a DMEM object")
805cef59  mov  rax,[rdi+0xe8]      ; object->handle
805cef67  mov  rax,[rax+0xa8]      ; cdev->si_drv1  == &dmem_container[i]
805cef6e  sub  rax, 0xffffffff83710e50 ; /0x138 -> container index
```

The chain is exact: `dmem_register_device` `0x805d94c0` creates, per container `i`,
a device-pager object with `vm_pager_allocate(OBJT_DEVICE=3, handle=/dev/dmem/cntN)`
(`0x805d96a4`), stores it at `container+0x40` (`0x805d96b2`), and marks it:

```
805d96b7  mov  qword ptr [rax+0x88], 0x1400000     ; object size = 20 MiB
805d96c2  mov  word ptr [rax+0x9e], 0
805d96cb  or   byte ptr [rax+0xa2], 1              ; <<< the "DMEM object" marker
805d96d2  call 0x8066a4a0                          ; vm_object_reference (permanent)
```

and `*(cdev+0xa8) = &container[i]` (`0x805d9696`). So `object->handle` (offset 0xe8)
is the `dmem/cntN` cdev, `cdev+0xa8` is the container, and the index arithmetic
recovers `i`. `FUN_805cbfc0` then walks the container's segment table
(`container+0x8e` = segment count; entries at `+0x98` va, `+0xa8` len, `+0xa0` pa).

For reference, generic objects do **not** have the marker: `_vm_object_allocate`
`0x8066a000` sets `[obj+0x9d]=type` and `[obj+0xa0]=<per-type 0/1/2/3/0x2000>`,
so byte `+0xa2` is 0.

### 2.2 Consequence

Because the whole range is translated from **one** container offset, the driver
first proves the range is one physically contiguous DMEM run, page by page
(`0x80a99480` loop, `0x80a98ea1..0x80a98f35` and `0x80a98cc5..0x80a98f06`):

```
entry->object == object && (object->flags8[0xa2] & 1) &&
(entry->offset - entry->start) + next_page_va == prev_offset + 0x4000
```

So `src` and `dst` must each be a **contiguous slice of a DMEM container** the
caller has mapped. No anon, file, stack, shm or device mapping is accepted
(`EACCES`/13, `0x80a996a2..0x80a996be`).

### 2.3 WebContent cannot create such a mapping

All creators funnel through `FUN_80811260`, which is an **authid deny-list**, and
the branch denies when it returns **non-zero**:

| path | site | test | result |
|---|---|---|---|
| `mmap_dmem` (syscall 628) | `0x80ce2b3b` | `call 80811260; test eax,eax; je map;` → `EPERM` | **[X]** EPERM |
| dmem ioctl `0xc0208024` | `0x805dae9b` | `jnz deny` | EPERM |
| `dmem/cntN` `d_mmap` | `0x805d9ab2` | "nonsecure WebCore process can't map DMEM" | EPERM (node absent anyway) |
| dmem ioctl `0xc030801e` | dispatch `0x805da790` | unit 4 **and** cap-62 | cap62=0 **[X]** |
| blockpool alloc+mmap | `0x80bba8d0` | pool empty **[X]** | dead |

`80811260` returns 1 for `authid ∈ {0x4800000010000004, …11, …12, …13} ∪
{0x4800000000001010}` and WebContent's authid is in that set **[X]**
(probe169/215; same reason `/dev/bt` fails at `0x80a5e5f1`). `cap62 = 0` is
established by the `mp3` open returning EPERM (**[X]** probe252).

Therefore from WebContent the very first step of every `0xc0305a01` fails with
`EACCES` before anything is wired or submitted.

---

## 3. Job object layout (0x1d8 bytes)

Derived from the ioctl, the completion callback and the crypto layer. All **[C]**.

| off | meaning |
|---:|---|
| +0x00 | `req` pointer, set to `job+0x38` at submit (`0x80a98fab`: `*(u64*)job = job+0x38`) |
| +0x08 | scratch: `job` during construction, then `&job->qlink` |
| +0x10 | completion callback = thunk `0x804725d8` → **`0x80a99130`** |
| +0x18 | callback argument = `job` |
| +0x20 | **handle / crypto tag** (assigned by `0x80a0e040` = `(++global)*0x10000`) |
| +0x28,+0x30 | tag-list links in the crypto framework |
| +0x38 | `struct crypt_req`, 0x138 bytes: `+0x00 u32 opcode=0x87030800` (engine 1, type 7) |
| +0x40 | `u32 src_len`  (= req+0x08) |
| +0x44 | `u32 dst_len`  (= req+0x0c) |
| +0x48 | `u64 src kva`  (= req+0x10, the DMAP address from §2.1) |
| +0x50 | `u64 dst kva`  (= req+0x18) |
| +0x170 | `u32 secure_flag` = 2 if caller authid is `0x4801…` else 0 (`0x80475468`→`80810fb0`) |
| +0x174 | `u32 status` (= req+0x13c, written by `crypto_done`) |
| +0x178,+0x180 | transient queue links used only while building the submit |
| +0x1a0 | `u64 src user VA` |
| +0x1a8 | `u32 src_len` |
| +0x1b0 | `u64 dst user VA` |
| +0x1b8 | `u32 dst_len` |
| +0x1c0 | `softc` |
| +0x1c8,+0x1d0 | TAILQ links (free list / completed list) |

---

## 4. The ioctl surface

`0x80a98970` (d_ioctl). Entry (**[C]**, `0x80a98981..0x80a98a5b`):

```
softc = cdev->si_drv1 (cdev+0xa8);  if (!softc) return ENODEV(0x13)
mtx_lock(&softc->sc_mtx)                       /* 0x806cf300 on softc+0x20 */
while (softc->state(+0xa8) == 1)               /* never true */
    msleep(&softc->state, &softc->sc_mtx, 0x1000, "zlib_ioctl", 0, 0, 0x100);
mtx_unlock(&softc->sc_mtx)
switch (cmd)
```

**Everything below runs without `sc_mtx`**, except the short submit and list
operations. There is no credential test anywhere in the handler **[C]**.

### 4.1 `0xc0185a03` — validate a buffer (no state, no wire)

```
param_3[0] = va, param_3[1] = len (u32).  len==0 || va==0 -> EINVAL(0x16)
s = va & ~0x3fff;  e = (va + len + 0x3fff) & ~0x3fff;  overflow or
    s < vmspace->min || e > vmspace->max  -> EACCES(0xd)
vm_map_lock; for each page in [s,e):
    entry = vm_map_lookup_entry(...);  if (!entry->object || !(object->flags8[0xa2]&1)) -> EACCES
    also require offset-contiguity across entries
vm_map_unlock; return 0
```

This is a pure "is this a contiguous DMEM range" query. It does **not** touch the
job array, the free list or `vm_map_wire` (**[C]**: `FUN_804d6e50` is not called
from `0x80a98970`; its only zlib caller is `0x80a99480`). Prior note §4.4 said
this command "builds a page list" — it builds nothing.

### 4.2 `0xc0305a01` — submit (the only path that wires)

Input `struct { u64 handle_out; u32 op; u32 pad; u64 src; u64 dst; u32 src_len; u32 dst_len; ... }` (0x30 bytes).

```
if (*(u32*)(arg+8) != 1) return EINVAL                       /* 0x80a98af0 */
job = free_list_pop(softc);  if (!job) return EBUSY(0x10)    /* 0x80a99340 */
job->req = 0; job->reqptr_scratch = job
memset(job+0x38, 0, 0x138);  job->opcode = 0x87030800
job->secure_flag = (authid & 0xff0f000000000000)==0x4801… ? 2 : 0     /* 0x80a98b1f */
job->src_va = arg->src;  job->src_len = arg->src_len
rc = zlib_hold_and_translate(src, src_len, &kva);            /* 0x80a99480 */
if (rc) { free_list_push(job); return EACCES(0xd); }          /* 0x80a98bb1 */
job->src_kva = kva;  job->req.src_len = src_len
b = fubyte(src);  if ((b & 0xf0) >= 0x41) {                   /* 0x804612c0 */
    vm_map_unwire(vmspace, src_page, src_end, 0);             /* 0x80a98dbd */
    free_list_push(job); return EOPNOTSUPP(0x2d); }           /* 0x80a98dc2 */
job->dst_va = arg->dst;  job->dst_len = arg->dst_len
if (!dst_va || !dst_len) { unwire(src); free_list_push(job); return EINVAL; }  /* 0x80a98e57 */
rc = zlib_hold_and_translate(dst, dst_len, &kva);             /* 0x80a99480 */
if (rc) { unwire(src); free_list_push(job); return EACCES(0xd); }              /* 0x80a98e4d */
job->dst_kva = kva;  job->req.dst_len = dst_len
job->qlink = ...;  *(job) = &job->req;  job->link = &job->qlink
mtx_lock(&softc->sc_mtx)                                       /* 0x80a98fb7 */
rc = sceSblServiceCryptAsync(job);                             /* 0x804f1070 */
if (rc) { mtx_unlock; zlib_unhold(job); return EIO(5); }       /* 0x80a991e0 */
softc->inflight++                                              /* 0x80a98feb */
mtx_unlock
*handle_out = job->tag;  return 0
```

Order matters: **src is wired first, then dst; the engine is submitted only after
both holds succeed.** Any failure between them unwires exactly what was wired.

### 4.3 `0xc0305a02` — reap a completed job

```
mtx_lock; walk softc->completed (head +0x80) for job->tag == arg->handle
if (!found) { mtx_unlock; return EINVAL; }                     /* 0x80a98ad8 */
TAILQ_REMOVE(job)                                              /* 0x80a98c28..0x80a98d17 */
mtx_unlock
if (job->tag == arg->handle) {                                 /* 0x80a98d26 */
    zlib_unhold(softc, job);      /* unwire src, unwire dst, free_list_push  0x80a991e0 */
    arg->out_len = job->dst_len;                               /* 0x80a98d40 */
    arg->status  = job->status;                                /* 0x80a98d49 */
    return 0;
}
```

This is the only path that releases a *successfully submitted* job, and it can
only find jobs that the completion callback has already queued.

---

## 5. The hold primitive: `0x80a99480`

**[C]**. Signature: `int hold_translate(u64 va, u64 len, u64 *kva_out)`.

```
s = va & ~0x3fff;  e = (va + len + 0x3fff) & ~0x3fff;
if (overflow || s < vmspace->min || e > vmspace->max) return -EFAULT(-14);
rc = vm_map_wire(vmspace, s, e, 0);                  /* 0x804d6e50, flags = 0 */
if (rc) return -EFAULT;
vm_map_lock(vmspace)
for each page p in [s,e):
    entry = vm_map_lookup_entry(vmspace, p, &entry);
    if (!entry || !entry->object || !(object->flags8[0xa2] & 1)) goto fail;
    if (!contiguous_with_previous(entry, p)) goto fail;      /* -EFAULT(-14) */
*kva = dmem_va_to_kva(va);                          /* §2.1 */
vm_map_unlock; return 0;
fail:
    vm_map_unlock; vm_map_unwire(vmspace, s, e, 0); return -EACCES(-13);
```

Key properties:

* **No `vm_page_wire`, no `bus_dmamap_load`, no `pmap_extract`.** The "pin" is
  `vm_map_wire` on the *map entry*; the address handed to the engine is derived
  from the **DMEM container's pre-reserved physical segment table**. For a DMEM
  object the wire does not even touch the pages (§7.0), so there is no page-level
  hold to drop.
* The wire is **counted, not a boolean**: `entry->wired_count` lives at
  `entry+0x6c`. `vm_map_wire` increments it for an entry that is already wired
  (`0x804d71ad: *(int*)(entry+0x6c) = count + 1`; the first wire sets it to 1 at
  `0x804d7321`), and `vm_map_unwire` decrements it (`0x804d6d0x`) calling
  `vm_map_entry_unwire` `0x804d5300` **only** when the count is 1
  (`0x804d6d1f`). So overlapping src/dst, or two jobs over the same range, are
  counted correctly and each hold is released once.
* For a DMEM object the wire does not even fault pages: `0x804d7376` takes the
  "object has marker, user VA" branch, sets `iVar5 = 0` and skips the fault-in
  helper `FUN_80915430`. The pages already exist in the container.

---

## 6. Submission, completion, and every hold/release site

### 6.1 Submission

`sceSblServiceCryptAsync` `0x804f1070` (the same function used by the in-kernel
PFS reader `0x80d86070`, which is what pins down the buffer direction):

```
804f1070: FUN_80a0e040(job)                 ; job->tag = (++global)*0x10000
          req = *(u64*)job;  req->[0x150] = job->tag
          sess = crypto_session[req->opcode>>31][(req->opcode>>24)&0x7f]; /* = [1][7] */
          (*[sess+0x18]+0x20)(req, sess)     ; scheduler SceSblC0107 accepts the request
```

On failure (impossible while the session exists, since `open()` configured it) it
calls `crypto_done(req, -37)` and returns `0x800f0425`.

**Direction.** The engine reads `src` and writes `dst` (**[H]**, high):
the ioctl validates `src`'s *first byte* with `fubyte` (`0x80a98d72`,
`(b & 0xf0) < 0x41`) and only range-checks `dst`; and the sibling caller
`0x80d86070` lays the same request out as `+0x08 len_in, +0x0c len_out,
+0x10 in_ptr, +0x18 out_ptr` (`0x80d86147/0x80d8614e`), fills `+0x10` before the
call (`memcpy(param_1,…,len)` at `0x80d861c3`) and drains `+0x18` after it. So
`job+0x48` (req+0x10) is read by the engine and `job+0x50` (req+0x18) is written.

So the attacker-controlled *content* is the source stream; the bytes the engine
writes are the compressed/decompressed output (for a decompress job, literal runs
pass through verbatim, so output content is substantially attacker-chosen).

### 6.2 Completion

```
engine/SceSblC0107 finishes
  -> crypto_done 0x80a0e2d0(req, status)   (or 0x80a0e0e0 on the abort path)
       lookup job by req->[0x150] & 0xffffffffff0000 in DAT_83cb02c0
       req->[0x13c] = status                       ; == job+0x174
       unlink from tag list (0x80a0e1b0)
       (*job->[0x10])(job->[0x18], status)         ; == 0x80a99130(job)
0x80a99130(job):
   mtx_lock(softc->sc_mtx)                          ; 0x80a99151
   TAILQ_INSERT_TAIL(&softc->completed, job)        ; 0x80a99156..0x80a99179
   if (--softc->inflight == 0) wakeup(softc)        ; 0x80a99180/0x80a9918b
   mtx_unlock
   run the unit's deferred queue (0x8051c080 on softc+0x48)
```

`0x80a99130` **does not touch the wire**. It only publishes the job.

### 6.3 Release table (exhaustive)

`vm_map_unwire` is `0x804d69b0`. Every call site that can unwire a zlib buffer VA
was found by scanning the whole text for reads of the job's VA fields
(`+0x1a0/+0x1a8` and `+0x1b0/+0x1b8`): the **only** functions that touch them are
`0x80a98700` (d_close), `0x80a98970` (ioctl error paths), `0x80a991e0` (unhold)
and `0x80a99130` (completion, which reads only `+0x1c0`). No suspend/resume
handler, no interrupt handler and no timer touches them (**[C]**).

| # | site | unwires | when it runs | can it precede engine completion? |
|---:|---|---|---|---|
| 1 | `0x80a98dbd` | src | `fubyte(src)` content check failed | **before submit** (engine never started) |
| 2 | `0x80a98e48` | src | dst hold failed | **before submit** |
| 3 | `0x80a98e97` | src | dst_va or dst_len == 0 | **before submit** |
| 4 | `0x80a996b9` (in `0x80a99480`) | the range it just wired | hold failed mid-walk | **before submit** |
| 5 | `0x80a9922a` (in `0x80a991e0`) | src | job reap (`0xc0305a02`) **or** submit failure | only for jobs on the completed list, or when submit returned an error |
| 6 | `0x80a99269` (same) | dst | as #5 | as #5 |
| 7 | `0x80a987db` (in d_close) | src | `close()` after `inflight == 0` | no |
| 8 | `0x80a9881a` (same) | dst | as #7 | no |

There is **no** cancel/abort/reset ioctl, no timeout inside the driver, and no
interrupt handler that unwires. The `inflight` counter is decremented only in
`0x80a99130` (`0x80a99180`).

---

## 7. Can a user drop the hold early? Path by path

### 7.0 Structural argument (why none of these can free a page)

For a DMEM mapping the VM never owns the physical memory:

* the `vm_object` is the per-container device-pager object created at boot and
  permanently referenced (`vm_object_reference` `0x8066a4a0` at `0x805d96d2`);
* `vm_map_wire` on such an object (marker bit0 + user VA) only bumps
  `entry->wired_count` / `entry->eflags`, it deliberately **does not wire the
  pages** (`0x804d737b`: `if (uVar14 >> 0x2f != 0) goto fault_in;` else
  `iVar5 = 0` — user-space DMEM skips `FUN_80915430`);
* `vm_map_entry_unwire` `0x804d5300` — the function that would drop a page wire —
  is a no-op for these objects:

```
804d5300: object = entry->object;
          if (object->type == 0xb) return;                  /* 0x804d5310 */
          if (object->[0xa2] & 4) { ...quota... }
          ...
          if (object == 0 || !(object->[0xa2] & 1) ||       /* DMEM marker */
              entry->start >> 0x2f != 0)                    /* kernel VA */
                 FUN_8066d0a0(...);                         /* vm_fault_unwire */
          entry->wired_count = 0;                            /* 0x804d53xx */
```

So deleting or unwiring a zlib-held mapping **cannot return a page to the VM page
allocator**: the only side effect is `wired_count = 0`. Everything below is
therefore a question of *mapping* lifetime, not page lifetime.

### 7.1 `munmap` — no; it either waits or drops a wire that has no pages behind it

`munmap` → `0x80cde150` → `vm_map_delete` `0x804d10e0`. For a normal (non-DMEM)
entry that is wired, the delete path sleeps and panics on timeout (**[C]**):

```
804d134e  test entry->eflags, 0x40100
804d1354  jz   804d1490                  ; not in transition -> delete path
...
804d1424  eax = DAT_83b60440
804d142a  esi = eax*5                     ; timeout = 5 * <global> (0 = forever)
804d1439  call vm_map_unlock_and_wait(map, ticks)     ; 0x804ceaf0
804d1440  jnz 0x804d19b1                  ; "[KERNEL] ERROR: unwire timeout ..." + panic("stop")
```

The delete path itself, `0x804d1490`, has a wired-count/quota consistency test
(`0x804d149b..0x804d14cf`); when it matches it calls `vm_map_entry_unwire`
(`0x804d14ed` → `0x804d5300`) and deletes the entry. For the zlib wire — taken
with `flags = 0`, so `MAP_ENTRY_USER_WIRED` is clear — the test normally fails and
the `vm_map_unlock_and_wait` path is taken. **Either way the DMEM pages are not
touched** (§7.0): the wait/panic branch never gets there, and the direct branch's
`vm_map_entry_unwire` only zeroes `wired_count`.

### 7.2 `madvise(MADV_DONTNEED)` — no; the object is excluded by a type flag

`madvise` → `0x80cde3a0` → `vm_map_madvise` `0x804d63f0` → `vm_object_madvise`
`0x8066bfe0`. The first thing that function does per object is (**[C]**):

```
8066c0e0  test byte ptr [r14 + 0xa0], 2
8066c0e4  jnz  skip                     ; whole object skipped
```

`_vm_object_allocate` `0x8066a000` initialises that u32 per object type from the
jump table at `0xffffffff817c9dc0`: type 3 (`OBJT_DEVICE`, the DMEM object) gets
**3** — bits 0 and 1 set. So `MADV_DONTNEED`/`MADV_FREE` skip every page of a
DMEM mapping regardless of wire state. (For completeness, even if a page were
examined, `0x8066bfe0` also skips pages with `wire_count != 0` or
`hold_count != 0`.)

### 7.3 `mprotect` — no

`vm_map_protect` changes protection in place; it never unwires and never frees.
A protection change on a wired entry is at worst `EACCES` from the map.

### 7.4 `close(fd)` — no; it waits for `inflight == 0`

`d_close` `0x80a98700` (**[C]**):

```
mtx_lock(&softc->sc_mtx)
if (softc->flags & 1) {
    while (softc->inflight != 0)                       /* 0x80a98740..0x80a98787 */
        msleep(softc, &softc->sc_mtx, 0x4c, 0, 0, 0, 0x100);   /* ignores timeout, loops */
    while ((job = TAILQ_FIRST(&softc->completed)) != NULL) {   /* 0x80a98842 */
        TAILQ_REMOVE(job);
        vm_map_unwire(vmspace, job->src_va page range, 0);      /* 0x80a987db */
        vm_map_unwire(vmspace, job->dst_va page range, 0);      /* 0x80a9881a */
        free_list_push(job);
    }
    softc->flags &= ~1;                                 /* 0x80a988af */
}
mtx_unlock
```

It waits for **all** jobs on the unit (not just this fd's — the softc is per-unit),
then unwires only the already-completed ones. Jobs that were submitted but not yet
completed are not on the list; but the wait guarantees there are none. **Correct
order: completion before release.**

### 7.5 Process exit — no

Exit closes the fd table (`fdfree` → `fo_close` → `d_close`), so the same wait
applies. A killed process becomes unkillable only if the engine wedges.

### 7.6 A second ioctl / abort — no

There is no abort command. `0xc0305a02` walks only `softc->completed`, which is
populated exclusively by `0x80a99130`. A handle for an in-flight job therefore
returns `EINVAL` (`0x80a98ad8`) and changes nothing.

### 7.7 Error paths — no

Covered by rows 1–6 of §6.3: every unwire before submission happens on a path
where `sceSblServiceCryptAsync` was never called, and the submit-failure path runs
only when `0x804f1070` returned an error (session missing), which cannot happen
while the node is open.

### 7.8 Overlapping ranges — no

Because `vm_map_wire` is counted (`entry->wired_count`, §5), src == dst or a
second job over the same range nests correctly; each hold is released once.

### 7.9 Cross-fd `close()`/`open()` — a real but non-write lifetime bug

This is the one defect I did find. There is **no per-unit open refcount**: the
softc's "initialised" bit is cleared by *any* `close()`, and `open()`
unconditionally `memset`s the whole 64-slot array when it is clear.

```
T1: ioctl(fd1, 0xc0305a01)  -> free_list_pop, hold src, hold dst   [no sc_mtx held]
T2: close(fd2)              -> inflight == 0 (T1 has not incremented yet),
                               completed list empty -> sets flags &= ~1, returns
T2: open("/dev/sce_zlib")   -> flags bit0 == 0 -> memset(0x7600 array)   [0x80a98620 loop]
T1: mtx_lock; sceSblServiceCryptAsync(job); inflight++; unlock
```

The job struct is zeroed after the engine has the request pointer. Outcomes:

* if the tag word (`job+0x188`, i.e. `req+0x150`) is already zero when the engine
  reports, `crypto_done` finds no tag → no callback → `inflight` stays 1 forever →
  `close()` hangs forever (and the mapping's wire is never dropped);
* if the callback does run, `0x80a99130` reads `job+0x1c0` (softc) as 0 and
  dereferences `0+0x20` → kernel page fault/panic.

Either way it is a **crash/DoS, not a controlled write**, and it still requires a
successfully submitted job, i.e. a DMEM mapping.

---

## 8. Verdict

| question | verdict |
|---|---|
| Does `/dev/sce_zlib` pin arbitrary user pages? | **No.** Only DMEM-container mappings; the "pin" is `vm_map_wire` on the entry, the engine gets a DMAP KVA of a DMEM page. |
| Is there any user-reachable early drop of the hold while the engine owns the pages? | **No.** 8 release sites, all pre-submit or post-completion (§6.3). `munmap` waits (and panics on timeout) or, on the quota-matching branch, calls a `vm_map_entry_unwire` that is a no-op for DMEM objects (§7.0); `madvise` is excluded by the object type flag; `close` waits; no abort ioctl. |
| Is the "engine writes into freed/reused pages" bug reachable from WebContent? | **No, on three independent grounds.** (a) The buffers must be DMEM mappings, and every DMEM mapper is denied to WebContent's authid / requires cap-62=0. (b) Even with a DMEM mapping, the target physical pages belong to a boot-time dmem container whose `vm_object` is permanently referenced (`vm_object_reference` at `0x805d96d2`, never released), so they are never returned to the VM page allocator. (c) The VM-side wire used here has no page backing to drop: `vm_map_wire` skips the page fault-in for DMEM objects (`0x804d737b`) and `vm_map_entry_unwire` skips the page-unwire (`0x804d5300`). |
| Is there any other lifetime bug? | Yes, one: the per-unit re-init race of §7.9 (kernel panic / permanent `inflight` leak). Reachability still requires DMEM. |
| Residual runtime question | Whether `crypto_done` (`0x80a0e2d0`) is invoked after the engine's last write is flushed. The driver treats the callback as completion; the `SceSblC0107` scheduler/ISR itself was not decompiled this pass. This is the only place where a hardware-ordering bug could still hide, and it is **not** a driver-side early release. |

Suggested classification: **C3 (prior report) is closed for WebContent.** Keep it on
the list only if a DMEM mapping primitive is ever obtained (e.g. if cap-62 turns
out to be set on some other firmware), in which case the interesting question
becomes the scheduler completion ordering, not the page hold.

---

## 9. Probe design (nothing run here)

### P-Z0 — reachability, zero risk (one boot, decides everything)

```c
struct zio { u64 handle; u32 op; u32 pad; u64 src; u64 dst;
             u32 src_len; u32 dst_len; u32 out_len; u32 status; };  /* 0x30 */

fd = open("/dev/sce_zlib", O_RDWR);                  /* expect >= 0: no cred gate */
map 0x8000 RW anon at A, fill with 0x00, fault it in.
struct zchk { u64 va; u32 len; u32 pad; } c = { A, 0x1000, 0 };
struct zio   z = { 0, 1, 0, A, A, 0x1000, 0x1000, 0, 0 };
errno=0; r1 = ioctl(fd, 0xc0185a03, &c);
errno=0; r2 = ioctl(fd, 0xc0305a01, &z);
```
Expected per this analysis: `r1 = -1 / errno 13 (EACCES)` and `r2 = -1 / errno 13`.
That confirms the DMEM-object gate and closes the lane for the jail.
If instead `r1 == 0`, the model in §2 is wrong and the submit path is live — stop
and re-audit before anything else (do **not** proceed to P-Z2 in that boot).

### P-Z1 — the §7.9 re-init race, no DMA needed, low risk

Needs a live submit, so it is only meaningful if P-Z0 unexpectedly passes. Then:

```
fd1 = open(); fd2 = open();
thread A: loop ioctl(fd1, 0xc0305a01, <valid DMEM src/dst>)
thread B: loop { close(fd2); fd2 = open(); }
```
Watch for: hang in `close()` (inflight stuck at 1) or a fault in `0x80a99130`
(`mov rbx,[rdi+0x1c0]` with 0). This is a panic-class probe; run last, single boot.

### P-Z2 — hold-ordering test (only with a DMEM mapping; medium risk)

Requires a process that can map DMEM (a helper with the right authid, or cap-62).
Use two DMEM pages `S` and `D` from one container, contiguous in container offset
(this is what `0xc0185a03` validates).

```
fill S with a valid input stream whose output is known (e.g. 0x41 * N).
struct zio z = { 0, 1, 0, S, D, 0x1000, 0x1000, 0, 0 };
r = ioctl(fd, 0xc0305a01, &z);                 // expect 0; H = z.handle
thread T: t0=now; r_m = munmap(D, 0x1000); t1=now;   // record time + result
main:     ioctl(fd, 0xc0305a02, &z2) with z2.handle = H;   // reap
          join T; print t1-t0, r_m, errno
          read D: does it contain the operation's output?
```
Two possible observations, both consistent with "no corruption":

* `munmap` blocks until the reap, `t1-t0 ≈ engine time`, `r_m == 0`, and `D`
  holds the engine output — the quota test took the `vm_map_unlock_and_wait`
  branch (§7.1). This is the expected shape.
* `munmap` returns immediately (`r_m == 0`) before the reap — the direct
  `vm_map_entry_unwire` branch was taken. Then `D` is unmapped; re-map the same
  DMEM range (needs the dmem map permission again) and check that the engine's
  output is still there. It must be: §7.0 says neither branch frees a page.

Then repeat with `madvise(D, 0x1000, MADV_DONTNEED)` in place of `munmap` and
re-check `D` after the reap. The output must still be present: `vm_object_madvise`
skips the whole DMEM object because its type flag word is 3 (§7.2). A third
variant races `close(fd)` against the submit and checks that `close` returns only
after the reap and that a later `0xc0305a02` fails with `EINVAL` (proving close
drained rather than leaked).

**Do not** run the "munmap and never reap" variant unless a panic is acceptable:
if the wait branch is taken it ends in `panic("stop")` after
`5 * DAT_83b60440` ticks.

---

## 10. Reproduction

* Ghidra: copy of `dump/ghproj` at `/tmp/opencode/ghproj_e`, headless with
  `-noanalysis -postScript DecompList.java`; scripts in `/tmp/opencode/agent_e/`
  (`DecompList.java`, `Refs.java`, `FnAt.java`). Outputs: `zlib0.txt`, `zlib1.txt`,
  `zlib2.txt`, `zlib3.txt`, `zlib4.txt`, `zlibpm.txt`, `helpers.txt`, `helpers2.txt`,
  `mtx.txt`, `madv2.txt`, `madv.txt`, `objmadv.txt`, `vmdelete.txt`, `vmdel_dis.txt`,
  `munmap.txt`, `dmemo[bj|map|create].txt`, `crypto*.txt`, `tq.txt`, `lock2.txt`.
* Instruction-level checks: `python3 /tmp/opencode/agent_e/kdis.py <va>-<va>` and
  `dumpdata.py <va> <len>`; raw scans for `or byte ptr [rX+0xa2],1`.
* Prior hardware evidence reused: probe169/215 (`mmap_dmem` EPERM, `80811260`
  true for WebContent), probe214 (`/dev` listing: no `dmem/cnt*`), probe218
  (dmem allocator live), probe221 (blockpool dead), probe252 (mp3 open EPERM →
  cap62 = 0).
