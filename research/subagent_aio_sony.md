# Static audit — Sony AIO family and `kqueueex`, PS5 14.00 (fresh pass)

**Status:** research note, 2026-11-30. Static only: no hardware, no commits, no publishing.
**Target:** `dump/kernel_1400/kernel_1400.elf` (build root `J03984597`, Sep 9 2026 build),
`TEXT_BASE 0xffffffff80210000`, file offset = VA − `0xffffffff80210000` + `0x10000`,
`dump/sysent_1400.csv`.
**Oracle used:** `dump/kernel.elf` (build root **`J04018345`**, a *later* build already imported as
Ghidra project `dump/tmp_diff/proj_oct` / `OctAudit`). It is the same image size and the same
functions shifted by a few kilobytes, so it can be diffed against 14.00 function-by-function.
It is used below only as a **fix oracle**: a logic change between the two builds is strong evidence
that Sony fixed a bug; absence of a change is weak evidence that the 14.00 logic is still current.

Method: Ghidra headless decompilation of the AIO/`kqueueex` call graph (scripts in
`dump/tmp_audit/`: `DecompList.java`, `DECOMP_ADDRS=<list>`), then every claim re-read in
`objdump -D -b binary -m i386:x86-64 --adjust-vma=…` on the byte slice. Helper semantics are the
ones established in `research/audit_sony_buffers.md` (copyin `0x80460eb0`, copyout `0x80460e00`,
`malloc` `0x80e314c0`, `free` `0x80e31770`). New helper identifications made here:
`0x806cf300`/`0x806cf8a0` = `mtx_lock`/`mtx_unlock`, `0x80e19dd0` = `mtx_lock_flags`,
`0x80e2ebe0` = `msleep`, `0x80e2f2a0` = `wakeup`, `0x80e75020` = `sx_slock`,
`0x80e757e0` = `sx_xlock`, `0x80e75fb0`/`0x80e76160` = `sx_sunlock`/`sx_xunlock`,
`0x804b3110` = `crhold`, `0x804b13d0` = `crfree`.

---

## 0. Bottom line

1. **The AIO object lifetime is guarded by an `sx` lock stored in the per-process id-table entry.**
   Every handler that touches an object takes it *shared* (`sx_slock`, `0x805a2620`); the only
   object-free path (`aio_multi_delete`) re-acquires it *exclusive* (`sx_xlock`, `0x805a29e0`)
   before freeing (a *fresh* id-table entry is also installed under the exclusive lock by
   `id_alloc`/`id_install`, but that is before the object is published). `poll`, `cancel` and
   `wait` therefore cannot race a free — the exclusive lock waits for them. This is why the
   "read handler vs delete" UAFs do **not** reproduce.
2. **The one thing the exclusive re-lookup does not validate in 14.00 is object identity.** It
   validates the 16-bit handle (13-bit slot + 3-bit entry generation) but not that the object
   behind that handle is still the same object. The later build `J04018345` added exactly that:
   it captures `*(u64 *)obj` before dropping the shared lock and compares it after re-acquiring
   exclusive (`0x805b8bfc` capture, `0x805b8c14` re-lookup, `0x805b8c26` `cmp %r14,(%rax)`).
   This is the Prolapse-class fix and confirms the root cause; it is **not** reported as a new bug.
   (The build-id delta only proves the oracle is later than the target; the shape of the added
   check matches the described 14.20 Prolapse fix.)
3. **The concrete public "delete the same id twice" trigger is a no-op in 14.00**, not a double
   free: when the re-looked-up `queue_ent[idx]` is `NULL`, 14.00 jumps straight to the shared-lock
   release (`0x805b8792` → `0x805b89cc`) without freeing anything. That is a plausible explanation
   for the public Prolapse retraction (see §4.1). The residual Prolapse hazard is a 3-bit
   generation ABA plus `sx` barging, which is a hypothesis, not something I can demonstrate
   statically as reachable.
4. **New, low-severity finding in `kqueueex`:** the handler installs the fd in `falloc` and only
   later calls `finit`; a sibling thread can `close(fd)` in that window. Sony's `close` bypasses
   the upstream `f_ops == &badfileops` guard (it walks the fd table directly). The creator's extra
   `falloc` reference prevents a UAF, so the result is *not* memory corruption: `kqueueex` returns
   **success with a file descriptor that is already closed**, and the kqueue is silently destroyed.
   Confirmed by disassembly; impact is a logic/DoS bug reachable only by racing your own threads.
5. **Gated, not sandbox-reachable:** `budget_delete(id)` frees a budget without honouring the
   `+0x44` reference that a `kqueueex` takes (`budget_delete(0)` *does* honour it). With a system
   actor deleting a budget that a live kqueue references, `kqueue_close` would lock/decrement
   freed memory. `budget_delete` needs cred bit-62 **and** authid E, and `kq+0x120` is only set for
   four system appids, so there is no WebContent path.
6. **Explicit negatives** (§6): `get_aio_debug_request_info` start-index OOB is unreachable; the
   `get_aio_debug_submit_info` counter `ebx` overrun does not write OOB; `aio_multi_poll` and
   `aio_multi_cancel` are lock-correct; `aio_submit`/`aio_get_data`/`aio_create` are syscall-0
   stubs; `aio_init` does check its `copyin`; `kqueueex` cred/fd/epollinfo/budget lifetime is
   balanced on every path (P2JB fix present). `netcontrol` not re-audited by instruction.

---

## 1. Per-target table

`S` = shared `sx` on the id-table entry, `X` = exclusive. "14.00 verdict" is what the code does;
"later build" is the `J04018345` diff result.

| # | syscall | handler (VA) | body | locking | 14.00 verdict | later build |
|---:|---|---|---|---|---|---|
| 668 | `aio_create` | `805b81b0` | — | — | stub: `thunk_FUN_8076aa20(td,0)` = `syscall(0)` | same |
| 661 | `aio_submit` | `805b81c0` | — | — | stub, same | same |
| 662 | `aio_multi_delete` | `805b81d0` | `805b81f0` | S then X | free path correct except object identity; same-id re-delete is a no-op | **+ token recheck** (Prolapse fix) |
| 663 | `aio_multi_wait` | `805b8ac0` | `805b8ae0` | S held across `msleep` | mode 0/1/2 counters, waiter nodes on caller stack; 13.60 bug patched | field offsets only |
| 664 | `aio_multi_poll` | `805b98d0` | `805b98f0` | S | reports state under reqhdr mutex; no free possible | field offsets only |
| 665 | `aio_get_data` | `805b9f50` | — | — | stub, `syscall(0)` | same |
| 666 | `aio_multi_cancel` | `805b9f60` | `805b9f80` | S | walks queue, cancels under reqhdr mutex; counter correct | field offsets only |
| 669 | `aio_submit_cmd` | `805ba950` | `805ba970` | allocates + installs | `n` 1..0x80, 32-bit products safe, cleanup re-locks X | field offsets only |
| 670 | `aio_init` | `805bb1c0` | | global `sx` `8370f300` | copies 0x3c, validates every field, checks copyin | same |
| 726 | `get_aio_debug_submit_info` | `805bb640` (no Ghidra function) | | raw id-table walk `805a2830` | bounded write; only leaks a count | same |
| 727 | `get_aio_debug_request_info` | `805bb980` | | raw id-table walk | index bounded by object count; no OOB (see §6.1) | field offsets only |
| 141 | `kqueueex` | `8051b4c0` | | fd table + `kq` | fd-creation race returns closed fd; all refs balanced | not in oracle diff |
| 362 | `kqueue` | `8051b230` | | same minus name/epoll | same fd-creation race (generic) | — |
| 568–571 | `budget_create/delete/get/set` | `807af590`/`807afc10`/`807aff20`/`807b0210` | | budget sx | gated bit-62 + authid; `delete(id)` skips `+0x44` | — |
| 609/610/650 | `budget_getid`/`get_ptype`/`get_ptype_of_budget` | | | — | gated, no user buffers | — |
| 622 | `ipmimgr_call` | `809eb760` | | handle table | all memory paths need a handle; see §4.3 | — |
| 99 | `netcontrol` | `80738670` | | — | patched 12.02; **not re-audited** | — |

---

## 2. The object model (reconstructed, 14.00)

### 2.1 Per-process id table (`proc+0xc48`, "idtable")

Created lazily by `evf_create`; layout used by every Sony object family:

```
+0x000  page table of 0x30-byte entries, 0x80 per page   (*(table + (i>>7)*8))
+0x218  mtx "idt mtx"          (entry alloc/free + lookups)
+0x220  u32 pages
+0x224  u32 next-free slot (low 13 bits)
+0x228  u32 max slots
+0x22c  u32 live count
+0x250  sx "idt sx" (per-proc serialisation for the table as a whole)
entry +0x00  ptr to 0x20-byte refcount object (actually a `struct sx`, size 0x20)
entry +0x08  u64 aux (family specific)
entry +0x10  ptr to object data
entry +0x18  curthread (lookup owner token)
entry +0x20  u16 type   (0x160 = AIO, 0x2000 = budget, 0x110/0x120 = evf/osem, …)
entry +0x22  u16 "busy" flag (805a2540 sets it; AIO uses 805a2520 so it is always 0 for AIO)
entry +0x24  u16 next-free/gen spill
entry +0x26  u16 state  (1 free, 2 allocating, 3 live)
entry +0x28  u16 generation
```

The exported handle is **16 bits**: `(gen & 7) << 13 | slot13`, compared in `805a2620` as
`((*(u32 *)(entry+0x28) & 7) << 13 | (h & 0x1fff)) == h` (`0x805a26xx`). Generation is incremented
on every free (`805a2570`: `entry->gen++`), so it wraps every **8** reuses of a slot.

Helpers:

| VA | meaning |
|---|---|
| `805a2020` | `id_alloc(table,&entry)` — takes `+0x218`, returns 16-bit handle |
| `805a2520` | `id_install(table,type,data,aux)` — type/data/aux, `+0x22 = 0` |
| `805a2570` | `id_free(table,slot,entry)` — state=1, data=0, gen++, push slot on free list |
| `805a2620` | `id_lookup(table,handle,type,&entry)` — `sx_slock(entry->ref)`, verifies state==3, returns data (type may be `~0`) |
| `805a29e0` | same, but `sx_xlock` and type must match exactly |
| `805a2830` | `id_lookup_index(table,index,type,&entry)` — raw slot index, **no generation check** (used only by 726/727 iteration) |
| `805a25f0` | release: `sx_sunlock`/`sx_xunlock` depending on owner |

### 2.2 AIO object (`malloc(0x30)`, type `0x81cf5f40`)

```
+0x00 u16 count          n (1 for single-mode, n for batch)
+0x02 u16 live           starts == count, -- on each successful sub-delete
+0x04 u32 mode           1..3 (aio_multi_* mode)
+0x08 u32 id             16-bit id-table handle
+0x10 ptr reqhdr array   1×0x58 (single mode, shared) or n×0x58 (batch, per sub)
+0x18 ptr per-app engine
+0x20 ptr descriptor copy  n × 0x28 (copyin of the user's request array)
+0x28 ptr queue_ent array  n × 8
```

### 2.3 Request header (`malloc(0x58)`, type `0x81cf5e60`) and queue entry (`malloc(0x58)`, type `0x81cf5df0`)

```
reqhdr: +0x00 u32 n        (single mode: n; batch: 1 per header)
        +0x04 u32 remaining (single: n; batch: 1)        -- delete requires 0
        +0x08 u32 state     (1 queued, 2 in-flight, 3 done, 4 cancelled)
        +0x0c u8  completed flag                          -- delete requires != 0
        +0x20 mtx "AIO req hd lock"
        +0x50 ptr waiter list (0x38-byte nodes)
        +0x58 end
queue:  +0x00 u32 id (handle | (sub<<16))
        +0x08 u64 engine token (from the file's aio ioctl)
        +0x10 ptr descriptor (into obj+0x20)
        +0x18 ptr "common" (0x30, one per submit; holds a crhold)
        +0x20 ptr reqhdr
        +0x28 split info
        +0x38 u32 state / completion status
        +0x40 ptr struct file* (ref held; freed with fdrop in free_queue_entry)
```

### 2.4 Later build (`J04018345`) layout change

The object gained an 8-byte identity token at `+0x00`, everything above shifts by 8:
`+0x00 u64 token, +0x08 u16 count, +0x0a u16 live, +0x0c u32 mode, +0x10 u32 id,
+0x18 reqhdr, +0x20 engine, +0x28 descriptors, +0x30 queue_ent`. `aio_multi_delete` now does
`tok = *(u64 *)obj` while still holding the shared lock and, after the exclusive re-lookup,
`if (*(u64 *)obj != tok) abort;` (`0x805b8bfc` / `0x805b8c26`). All other AIO handlers changed
only in field offsets. **This one delta is the Prolapse fix (the oracle build is later than the target, which is all the build-id delta proves).**

---

## 3. Locking, and why the obvious races are closed

`aio_multi_poll`, `aio_multi_cancel`, `aio_multi_wait`, `aio_multi_delete`, `get_aio_debug_*`
each resolve the id-table entry once and keep the entry's `sx` shared for the whole syscall
(wait keeps it across `msleep`). The object-free path is the only handler-level `sx_xlock` user. Consequently:

* poll/cancel/wait cannot observe a freed object: the deleter blocks on `sx_xlock` until they
  release;
* a `poll` that repeats the same id re-uses the cached data pointer, but it is inside the same
  syscall and still holds one shared reference, so this is not a UAF;
* `delete` blocks (uninterruptibly) behind any in-flight `wait` on the same object. A waiter that
  never wakes is a hang, not corruption (msleep is `PCATCH`, so a signal releases it).

The only gap left by this scheme is a **change of object identity** between the shared lookup and
the exclusive re-lookup, i.e. the token check added in the later build.

---

## 4. Candidates

### 4.1 Prolapse class — *known bug, not claimed as new; mechanism pinned* (confirmed static facts)

**Where:** `aio_multi_delete` (`0x805b81f0`). Phase 1: `id_lookup` shared (`0x805b8524`), reads
`reqhdr` of `queue_ent[id>>16]`, requires `reqhdr+4 == 0` and `reqhdr+0xc != 0`
(`0x805b8733`/`0x805b873d`), releases shared (`0x805b874b`), then `id_lookup` exclusive
(`0x805b8760`). After the re-lookup 14.00 validates only:

* the returned object is non-NULL (`0x805b8765`),
* `*(u16 *)(obj+2) == 1` (`0x805b8787`),
* `queue_ent[id>>16]` is non-NULL (`0x805b8792`).

It never compares the object to the one seen in phase 1. The later build added
`tok = *(u64 *)obj` at `0x805b8bfc` and `cmp %r14,(%rax)` at `0x805b8c26`; mismatch jumps to
`0x805b8d51` and aborts without freeing. This is a confirmed, verifiable fix delta and pins the
root cause of the Prolapse family.

**Important negative that explains the retraction:** the obvious trigger — delete the same id from
two threads — does **not** free anything in 14.00. When the second thread wins the exclusive lock,
`queue_ent[idx]` is `NULL` (the first thread zeroed it), and `0x805b8792` jumps directly to the
shared-lock release at `0x805b89cc`. The whole free block (common, queue entry, reqhdr/descriptor/
queue arrays, object, id-table entry) is inside `if (queue_ent[idx] != NULL)`. Net effect: one
delete, the other a silent success. With `n >= 3` the same is true because `obj+2` is still `>1`.
So a same-id double delete cannot free a live sibling in 14.00 — consistent with the public
"cannot be made to corrupt memory on PS5" result.

**Residual hazard (hypothesis, not demonstrated reachable):** the handle carries only 3 generation
bits. If a second thread can free/reuse the same id-table slot 8 times *and* the new object is
installed with the same handle while the deleter waits for `sx_xlock`, the re-lookup returns a
different live object and phase 2 frees it using phase-1 assumptions. The window exists only
between `sx_sunlock` (`0x805b874b`) and `sx_xlock` (`0x805a29e0`). Forging that window requires
`sx` writer barging (or preemption) plus 8 complete alloc/free cycles; I could not construct a
statically convincing sequence, and this is exactly what the later token check eliminates.
**Do not re-report as a 14.00 exploit.**

### 4.2 `kqueueex` fd-creation race — *new, confirmed, low impact* (logic/DoS, not memory safety)

**Where:** `kqueueex` `0x8051b4c0`; `falloc` `0x80938e40` = `80938f20` (file alloc) +
`80938cd0` (finstall); `finit` `0x8093a340`; close syscall `0x80938250` → `0x80938260` →
`closefp` `0x80937c40` → file release `0x80939c60`.

**Order in the handler:** `chgkqcnt` → `falloc` (fd visible in the table) → `malloc(0x128,
M_WAITOK|M_ZERO)` (can sleep) → field init → optional `copyinstr` of the name → epollinfo
registration → fd_kqlist insert → `finit(fp,3,5,kq,&kqueueops)` → `fdrop(fp)` →
`td_retval[0]=fd`.

**The divergence:** upstream `kern_close` obtains the file through `fget()`, which rejects
`fp->f_ops == &badfileops`; the in-creation file has `f_ops = &badfileops` (`0x82445ee8`, set in
`80938f20`), so upstream `close()` during the window returns `EBADF`. Sony's `kern_close`
(`0x80938260`) walks the fd table directly under the fd-table `sx` and calls `closefp` with no
`badfileops` check. A sibling thread that calls `close(K)` after `finstall` and before `finit`
therefore *does* close the fd slot.

**Why it is not a UAF:** `falloc` returns two references (fd table + caller). `80938cd0` increments
`f_count` to 2 before publishing the fd, so the racing close only drops it to 1; `finit` writes to
a live `struct file`, and the creator's final `fdrop` drops it to 0 and invokes `fo_close` =
`kqueue_close`, which frees the kqueue and removes it from the fd_kqlist and the epollinfo list.
Every path produces exactly one `kqueue_close` (refcount is atomic). The only observable effect is
that `kqueueex` returns `0` with `td_retval[0] = K`, while `K` is already free; if another thread
opens a file it can land on `K`, and subsequent `kevent(K)` then operates on a file that is not the
kqueue (FreeBSD's `kern_kevent_fp` re-checks `f_type`, so this is a userspace-visible logic bug,
not a kernel type confusion).

**Minimal trigger sketch (lab only):**
```
arrange a hole so the next fd is K (open/dup until K is lowest free)
spawn T1: for(;;) close(K);
main:    for(;;) kqueueex("x");  // returns 0 and fd K
         if (fcntl(K,F_GETFD) == EBADF) hit++;   // kqueueex returned a closed fd
```
Impact: reproducible "success with invalid fd" / kqueue immediately destroyed; if `K` is recycled
the app's later operations hit the wrong file. No OOB, no UAF, no leak of kernel memory.

The later build keeps the exact same ordering (its `kqueueex` at `0x8051b8a0` is the same function
modulo addresses: `falloc` `0x8093a850`, `finit` `0x8093bd50`, `fdclose` `0x8093b870`), i.e. Sony
has not treated this as a bug. That is consistent with the analysis above: it is benign from a
memory-safety point of view.

### 4.3 `budget_delete` vs the kqueue budget reference — *real mismatch, gated*

`kqueueex` can attach a budget reference to the kqueue when
`proc+0x5d8 > 0xfffffff` and the appid is one of `{0, 0x10000, 0x10200, 0x10300}`
(`0x8051b6xx`). It stores the pointer at `kq+0x120` after `807af4a0` increments `budget+0x44`
under `budget+0x28`; `kqueue_close` (`0x8051d5c0`) calls `807af530`, which locks `budget+0x28` and
decrements `budget+0x44`.

`budget_delete` (`0x807afc10`):

* `budget_delete(0)` ("delete my own budget") **does** check `*(int *)(budget+0x44) != 0` and
  returns `0x10` (EBUSY);
* `budget_delete(id)` takes `id_lookup` exclusive and frees the budget when
  `*(int *)(budget+0x38) < 1` — it never looks at `+0x44`.

So a budget referenced only by a kqueue can be freed; a later `kqueue_close` would
`sx/spin-lock` and decrement `freed+0x28/+0x44`. **Reachability:** `budget_delete` requires
`cred->flags60` bit 62 (`0x80810f20`) **and** authid E (`0x808110e0`), and the `kq+0x120`
reference is only taken for four system appids, so a uid-1 WebContent kqueue never has one.
No gate bypass found; reported as a gated integrity bug, not a sandbox primitive.

### 4.4 `ipmimgr_call` (622) 0x201 reply/event — *one level deeper: still needs a handle*

The 0x201 dispatch is `809ec620` (after `809ec5d0`), and the reply path analysed in
`research/subagent_ipmi_backends.md` is `0x809f0390` (C1: packet header `+0x18` used as an index
into `session+0x47c/0x488/0x608` with no bounds check; C2: unbalanced `releaseIpmiCB` on event
0x40). Nothing in the 14.00 dispatch changes that conclusion: every backend first resolves an
ipmimgr handle with `referIpmiCB`, and handles are only created by cmd 0/2/4
(`808164a0` → `id_alloc` on the global id table `8277e210`), which are policy-gated to five Sony
authids / a pre-existing server handle. A 0x201 reply can only be produced by the peer that owns
the session's server side, i.e. a system process; a WebContent client that already holds a client
handle cannot send 0x201 to itself. **C1/C2 remain handle-gated; no new ungated path found.**

---

## 5. Ranked list

| rank | finding | primitive | reachable from WebContent? | confidence |
|---:|---|---|---|---|
| 1 | Prolapse identity recheck missing in 14.00 (§4.1) | object free/type confusion — *known, retracted* | yes, but not demonstrated | confirmed missing check + confirmed 14.20 fix; exploitability unchanged |
| 2 | `kqueueex` fd-creation race (§4.2) | bogus fd / destroyed kqueue (logic, DoS) | yes (needs a sibling thread) | confirmed by disassembly; no memory-safety impact |
| 3 | `budget_delete(id)` ignores `+0x44` (§4.3) | UAF lock/decrement on a freed budget | no (bit-62 + authid E, system appid only) | confirmed code path, gated |
| 4 | ipmimgr 0x201 C1/C2 (§4.4) | OOB index write / unbalanced release | no (needs ipmimgr session handle) | previously confirmed, still gated |

Nothing in this pass is a bootable 14.00 WebContent primitive.

---

## 6. Explicit negatives (with the check that produced them)

### 6.1 `get_aio_debug_request_info` (727) start-index OOB — **unreachable**

The loop at `0x805bbc09`–`0x805bbc0d` runs `local_3c` from 0 to `reqhdr->n - 1` and reads
`descriptor[uVar13 + local_3c]` (`0x805bbc21`/`0x805bbc2a`), where `uVar13 = id >> 16` (bounded by
`0x805bbbd6`/`0x805bbbdc` against `*(s16 *)(obj+0)`). That *looks* like an OOB of up to `n-1`
descriptors. It is not reachable because the two factors are mutually exclusive:

* batch mode (`cmd & 0x1000`, object count `= n`): each queue entry has its **own** reqhdr with
  `n = 1` (`0x805bacad` `imul $0x58`; init `*hdr = 0x100000001`), so the loop runs once and reads
  `descriptor[uVar13]`, in range;
* single mode (one shared reqhdr with `n = n`): the object count is forced to **1**
  (`0x805bad63` `mov $1,%ax`, stored at `obj+0` and `obj+2`), so `uVar13` must be 0.
* the copyout length check (`0x805bbc7d` ff.) uses `local_3c = reqhdr->n` and the buffer is
  `uVar3*0x18` with `uVar3 >= n`, so no write OOB either.

Same function, same reasoning as Relapse's debug leak but a *different* candidate mechanism; the
Relapse leak itself is the UAF/copyout of stale request state, which the mode-2 counter patch
addresses (unchanged in the later build, so Sony considers it fixed).

### 6.2 `get_aio_debug_submit_info` (726) — **no OOB write**

Raw handler body at `0x805bb640`. `ebx` is a *global* output counter; it increments even when
`ebx >= a2` (the `jge 0x805bb870` skip target still executes `inc ebx`), so `ebx` can exceed the
user count. But the write is guarded by `cmp a2,ebx; jge skip`, and the copyout is guarded by
`ebx <= a2` (`0x805bb920`), so neither can run past the `a2 * 0x10` buffer. Only the entry count is
copied out when `ebx > a2`. The structs copied are four 32-bit fields (id, state, mode, status) —
no pointers.

### 6.3 `aio_multi_poll` (664) — clean

`id_lookup` shared (`0x805b9c6a`) is held until the end; the object pointer is cached only for a
repeated id inside the same syscall; each queue entry is re-read and `NULL`-checked
(`0x805b9cc0` area); the state read is under the reqhdr mutex (`puVar2+8` = `reqhdr+0x20`,
`0x805b9def`/`0x805b9e56`); every early exit releases the shared lock exactly once
(`local_dc` bookkeeping). No free can interleave (§3).

### 6.4 `aio_multi_cancel` (666) — clean

Same shared lock. The per-sub loop resets its index to 0 only when `reqhdr->n > 1` (single mode),
otherwise keeps the caller's `id>>16`; `queue_ent` `NULL` is tolerated only when the object count
is 1 (where the entry cannot be `NULL`). `reqhdr+4` is decremented once per *successfully cancelled*
request inside the loop (not once per syscall), so `remaining` accounting is correct for both
modes. The waiter walk (`0x805bcac0`) runs while the caller still holds the reqhdr mutex, so it is
serialised with the waiter's unlink.

### 6.5 `aio_multi_wait` (663) — patched; no new path

Mode must be 0/1/2 (`0x805b8c96`); `n` must be 1..0x80 (`0x805b8c6f`); the 13.60 decrement bug's
guard is present (`(0 < local_7c) && (mode != 2 || local_74[0] != 0)`). Waiter nodes are linked
into `reqhdr+0x50` under the reqhdr mutex and unlinked under the same mutex; the waker takes each
node's own `&local_a0+0x18` mutex. The remaining theoretical hazard (waker walking the list after
the waiter returns) requires the unlink to miss, which requires `reqhdr+0x50 == NULL` with the node
still linked — no path produces that. Later build unchanged (field offsets only).

### 6.6 `aio_submit_cmd` (669) — clean

`cmd & 0xfff` must be 1 or 2; `mode` 1..3; `n` 1..0x80 (`0x805baa75`); all products are
`n*0x28`, `n*0x58`, `n*8`, `n*4` with `n <= 0x80`, so the 32-bit `imul` cannot truncate. Descriptor
copyin result is checked. The error path re-acquires the entry exclusive (`805a29e0`), frees the
object's arrays/object, then releases; it does not use the stale object pointer after the
re-lookup (it uses the re-lookup result).

### 6.7 `aio_submit` (661), `aio_get_data` (665), `aio_create` (668) — dead

`0x805b81c0`, `0x805b9f50`, `0x805b81b0` are one-liners `thunk_FUN_8076aa20(td,0)`; `8076aa20` is
`sysent[0].sv_handler`. They execute syscall 0 (the indirect-syscall stub) — no AIO object is
touched.

### 6.8 `aio_init` (670) — copyin **is** checked

`FUN_805bc840` is `copyin(uva, kva, 0x3c)` followed by `ret` (tail call, `0x805bc873` `jmp
copyin`); Ghidra types it `void`, but the caller (`0x805bb1c0`) assigns and tests the result
(`iVar7 = FUN_805bc840(...); if (iVar7 != 0) { log; unlock; return iVar7; }`), so a faulting
pointer does not drive the config from uninitialised stack. All fields are validated
(`<= 0x80`, `1..0x1000000`, mode 0/1) before being written to the per-appid global. Only oddity:
`*(int *)(cfg+0x4a0) == 0` means "initialise only once", i.e. a process that wins the race to the
first AIO call for its appid can set the tunables; they are still range-checked.

### 6.9 `kqueueex` — cred/fd/info lifetime balanced

* `crhold(td_ucred)` at `0x8051b6xx` → `crfree` on the `copyinstr` error path (`0x804b13d0`) and in
  `kqueue_close` (`0x8051d5c0`). P2JB's missing `crfree` is fixed.
* `chgkqcnt` (`0x806ab320`) +1 is undone on every error path and in `kqueue_close` (−1).
* `falloc`'s extra reference is dropped by the inline `f_count--/fdrop` after `finit`, and by the
  copyinstr error path after `fdclose` (`0x80939e60`), which itself drops the fd-table reference.
* the global `bnet_epollinfo` node (`80aa4be0`) is removed by pointer in `kqueue_close`
  (`80aa4d20`); the list is serialised by the `83d6dd08` token.
* `kq+0x120` budget reference is dropped by `807af530` in `kqueue_close` (but see §4.3 for the
  `budget_delete` side).
* `kq_fdp` is NULLed and the kqueue is unlinked from `fdp+0x60` (`fd_kqlist`) before free.
* the only deviation is the fd-creation race in §4.2 (no memory-safety consequence).

### 6.10 Debug-only paths are dead on retail

Every AIO "debug fill" (`*(u32 *)(dbg + i*0x18) = …`, `(long)*(u64 *)(qe+0x10) >> 4 ^ …`) is
guarded by `FUN_80d2d1e0` = `boot_mode == 3 || boot_mode == 4` (devkit/testkit). On retail these
branches do not execute, so the debug-array stores (including the `poll`/`cancel`/`delete`
info-fill) cannot be used as kernel-memory primitives.

### 6.11 `netcontrol` (99)

Explicitly out of scope per instructions (patched 12.02); not re-audited.

---

## 7. Trigger sketches

**Prolapse-shape check (lab, non-destructive):** batch-submit a 2-entry object
`aio_submit_cmd(cmd=1|0x1000, desc[2], n=2, mode=1, out)`; wait for sub 0 to complete; then race
two threads calling `aio_multi_delete(handle|0<<16)`. Expected on 14.00: one delete frees entry 0,
the other returns success without freeing (observed code path `0x805b8792` → `0x805b89cc`). This
is the measurement that distinguishes the "no-op" behaviour from the public Prolapse claim.

**`kqueueex` fd race (lab):** leave fd `K` free, then continuously `close(K)` from one thread
while the main thread loops `kqueueex("x")`; count iterations where the return is 0 but
`fcntl(K,F_GETFD) == EBADF`. No kernel memory is corrupted; the kqueue is closed by the creator's
final `fdrop`.

**`budget_delete` (needs a system context):** create a kqueueex in one of the four system appids so
`kq+0x120 != 0`; then `budget_delete(bid)` with a cred holding bit 62 and authid E; then close the
kqueue. The close path locks `budget+0x28` and decrements `budget+0x44` on memory freed by
`budget_delete` (`0x807afc10` free block, `0x807af530` decrement). Not reachable with a uid-1
credential.

**ipmimgr 0x201:** unchanged from `research/subagent_ipmi_backends.md`; requires a session handle
from cmd 0/2/4 and therefore one of the five Sony authids or a pre-existing server handle.

---

## 8. Address appendix (14.00 unless noted)

```
AIO
805b81b0 aio_create stub            805b81c0 aio_submit stub          805b9f50 aio_get_data stub
8076aa20 sysent[0] handler (thunk target)
805b81f0 _aio_multi_delete          805b8ae0 _aio_multi_wait
805b98f0 _aio_multi_poll            805b9f80 _aio_multi_cancel
805ba970 _aio_submit_cmd            805bb1c0 __aio_init
805bb640 _get_aio_debug_submit_info (raw, no Ghidra function)
805bb980 _get_aio_debug_request_info
805a2020 id_alloc   805a2520 id_install  805a2570 id_free
805a2620 id_lookup_shared  805a2830 id_lookup_index  805a29e0 id_lookup_exclusive
805a25f0 sx_release 80e75020 sx_slock 80e757e0 sx_xlock 80e75fb0 sx_sunlock 80e76160 sx_xunlock
delete: 805b8524 first lookup | 805b8733/805b873d phase-1 reqhdr checks | 805b874b sx_sunlock
        805b8760 exclusive re-lookup | 805b8787 obj+2==1 | 805b8792 queue_ent==NULL -> 805b89cc
        805b87e2 obj+0==1 branch | 805b89c7 id_free | 805b89d0 sx_release
727:    805bbbd6/805bbbdc id>>16 bound | 805bbc09 loop bound | 805bbc21/805bbc2a descriptor read
        805bbc7d count copyout | 805bbca9 length copyout
80d2d1e0 boot_mode()==3||4 (devkit gate for all debug-fill paths)

later build J04018345 (dump/kernel.elf)
805b86a0 _aio_multi_delete | 805b8bfc token capture | 805b8c14 exclusive re-lookup
805b8c26 cmp token | 805b8d51 abort | new object layout +0x00 token, count +0x08

kqueueex
8051b4c0 kqueueex   8051b230 kqueue
later build: 8051b8a0 kqueueex (same ordering; falloc 8093a850, finit 8093bd50)
80938e40 falloc=80938f20(alloc,f_ops=&badfileops 82445ee8)+80938cd0(finstall,f_count++)
8093a340 finit     8051d5c0 kqueue_close   80aa4be0 epollinfo add   80aa4d20 epollinfo del
806ab320 chgkqcnt  806aad60 rlimit(td,13)
80938250/80938260 close syscall  80937c40 closefp  80939c60 file release
8051cb00 knote-fd close (called from closefp)

budget
807af590 create 807afc10 delete 807aff20 get 807b0210 set
807af4a0 budget_ref (+0x44) 807af530 budget_unref  80810f20 cred bit-62  808110e0 authid E

ipmimgr
809eb760 ipmimgr_call  809ec5d0  809ec620 (0x201)  809f0390 reply path (C1)
```
