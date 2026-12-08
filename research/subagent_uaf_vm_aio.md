# VM / mmap / AIO / thread UAF sweep — PS5 14.00 (static)

**Status:** subagent note, 2026-11-30. Static only: no hardware, no network, no commits,
no publication. Only this file was written.
**Target image:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, `J03984597`).
Text VA base `0xffffffff80210000`, text file offset = VA − base + `0x10000`.
Program headers (needed for non-text): R-only `0xffffffff80ef0000` @ file `0xcf0000`,
RW `0xffffffff81c95000` @ file `0x1a95000` (`readelf -l`).
**Fix oracle:** `dump/kernel.elf` (Oct 27 build, `J04018345`). Same segment layout,
functions shifted by a few KB. Used only as a later-build oracle.
**Tools:** `research/kd.py` + capstone 5.0.7, `dump/tmp_audit/out/*.c` (Ghidra),
source comparison `research/.tmp_decomp/11.4/`.
**Warning about the decomp cache:** `dump/tmp_audit/out/` mixes two images. Files whose
name is a 14.00 function address (verified by disassembling the same VA in
`kernel_1400.elf`) are 14.00; files such as `ffffffff805b86a0.c` / `ffffffff805b8fa0.c`
are **Oct-build** bodies at their own (shifted) VAs. Do not mix them.

---

## 0. Bottom line

1. **Live candidate (reclaimable UAF): Sony `aio_multi_delete` (662) object-identity
   gap.** 14.00 phase 1 resolves the handle, validates the request and drops the
   shared `sx`; phase 2 re-acquires the entry **exclusively but never rechecks that
   the object behind the handle is the same object**. If the slot is freed and
   reallocated eight times (3 generation bits) while phase 1's deleter is asleep
   on the idt mutex/`sx_xlock`, and its single re-lookup then lands in a live
   window with the wrapped handle, phase 2 frees the *new* object's queue
   entries, request headers, descriptor array and object using phase 1's `sub`
   index and assumptions. A fresh **single-mode** submission has
   `count == 1`, `live == 1` and pending queue entries, so phase 2 takes the
   "free the whole object" branch and frees every queue entry **even while the
   entries are still linked in the engine's pending list**. That is a UAF on
   `malloc(0x58)` queue entries (malloc zone **128**) which the aiod thread later
   walks and uses (`qe+0x40` file pointer / `qe+0x10` descriptor pointer).
   Addresses and the reclaim plan are in §2.
2. **Correction to the working assumption in the addendum.** The Sep 9 → Oct 27
   diff is **not** instruction-identical for `aio_multi_delete`. The Oct build
   rewrote the delete body onto a new id-table API and added exactly the identity
   token: capture `r14 = *obj` at `0x805b8bfc`, exclusive re-lookup at
   `0x805b8c14`, `cmp *obj, r14` at `0x805b8c26`, abort at `0x805b8d51`. The 14.00
   body (`0x805b81f0`) has none of this. So the 14.00 live candidate above is
   *fixed* in the Oct 27 image; a chain that works on both images must use a
   different defect. See §2.7 for what to re-check on the Oct 27 console.
3. **No live UAF found in the VM/mmap family.** The 11.4 lock idioms are preserved
   (msync takes an object reference before dropping the map lock; mincore/msync/
   vm_map_wire/vm_map_delete re-look-up on the internal generation counter before
   touching an entry after an unlock). Evidence in §3.
4. **No live UAF found in the thread/ucontext family.** `tdfind` (`0x80dbacf0`)
   returns the target thread with the proc mutex held, so it cannot be unlinked or
   freed under the caller; the ucontext is copied through a kernel stack buffer,
   never through a saved `td` pointer. Evidence in §4.
5. **Closed as before:** `free_stack` page UAF (do not reopen), the previously
   tested same-id double-delete trigger (a no-op; distinct from the live ABA
   candidate in item 1), mmap2/batch_map length arithmetic,
   blockpool/`mmap_dmem` authid gates, POSIX AIO (`cap_check(0x2ab)`),
   `umtx` op 25 (SHM).

---

## 1. Candidate table

Legend: **LIVE** = static path exists and is attacker-reachable in principle;
**GATED** = real defect, blocked by cred/authid/boot-mode; **CLOSED** = no
lifetime defect after instruction-level review; **KNOWN** = already reported.

| # | Object / site | Free site | Later use | Allocator | Reclaim with controlled bytes? | Reachability | Verdict |
|---|---|---|---|---:|---|---|---|
| A1 | AIO object identity gap, `aio_multi_delete` 662 | `0x805b89b1` (`free(obj)`), `0x805b8983/898c/899d` (`reqhdr[]`, `descriptors[]`, `queue_ent[]`), `0x805b8872/88d6/88fb` (`free_queue_entry`) | aiod completion `0x805bd3b0`: `qe+0x40` fdrop `0x805be219`, `qe+0x10` descriptor `0x805be032`, `qe+0x20` reqhdr | `malloc(0x30)`→zone 64, `malloc(0x58)`→zone 128, `malloc(n*0x28)`→64, `malloc(n*8)`→16/32 | **Yes** for qe: zone 128; a transient 128-byte user-controlled `IP_MSFILTER` malloc reaches that zone | uid-1, multi-thread + 8 id-slot reuses | **LIVE (hypothesis, needs timing win)** |
| A2 | Missing `sub < count` recheck after exclusive re-lookup | same as A1 | same as A1 | same | same | same as A1 (ABA only) | part of A1 |
| A3 | `aio_multi_poll` writes `reqhdr->completed=1` | — | `aio_multi_delete` phase 1 trusts it | — | — | uid-1 | **CLOSED** (state≥3 under the same reqhdr mutex as the completion; §2.6) |
| A4 | `aio_multi_wait` waiter node on caller kernel stack | syscall return | aiod waiter walk `0x805be25c` | kernel stack | no | uid-1 | **CLOSED** (node unlink under the reqhdr mutex; Relapse recheck present) |
| A5 | `aio_multi_cancel` re-queue | — | engine pending list | — | — | uid-1 | **CLOSED** (`0x805bcac0` unlinks the qe from the same TAILQ head and marks it 4) |
| A6 | `aio_submit_cmd` post-unlock free | `0x805bafdc` releases X, then frees at `0x805bb025..0x805bb0ff` | none: id slot already state=1/data=0 | zones above | n/a | uid-1 on EFAULT copyout | **CLOSED** (unreachable after submission; see §2.6) |
| A7 | POSIX AIO (255/256/314–317/359/465) | — | — | — | — | `cap_check(0x2ab)` on every entry | **GATED** |
| A8 | `aio_mlock` 688 | — | 14.00's only **ungated** AIO entry (`0x80da7150` → `0x80da5800`, op 4) | `kaiocb` | — | uid-1 | residual reachability (§2.8) |
| V1 | `vm_map_entry` after munmap/madvise/msync/mlock unlock | — | re-walk | UMA `mapentzone` | entry fields partly user-chosen | uid-1 | **CLOSED** (generation re-lookup) |
| V2 | `vm_object` in msync | — | `vm_object_sync` after unlock | UMA `obj_zone` | another vm_object, not user bytes | uid-1 | **CLOSED** (reference taken) |
| V3 | shm name buffer | `0x80a1c2c9`, `0x80a1c43b`, `0x80a1c4a6` | none | `malloc(0x400)` | yes | uid-1 | **CLOSED** (freed only on the path that stops using it) |
| V4 | `batch_map` node list | `0x80ce1900` | none | UMA `0x83e37278`, 0x28 | yes | uid-1 | **CLOSED**; gate failure leaks the list (DoS) |
| V5 | `free_stack` 620 page UAF | `0x80db4ef0` | stale PTE | VM page | allocator FIFO/pool split | uid-1 | **CLOSED / do not reopen** |
| T1 | `struct thread` after `thr_exit` | `thread_exit` | `thr_get/set_ucontext`, suspend/resume, kill, name | UMA thread zone | new thread (zeroed fields) | uid-1 | **CLOSED** (proc mutex held by `tdfind`) |
| T2 | `td_map_def_user` carried across thread reuse | `vm_map_process_deferred` | next thread's deferred free | UMA entry | entry fields | uid-1 | **CLOSED** (thr_create zeroes 0xd8..0x3b0 and 0x3d8/0x3e0/0x3e8) |

---

## 2. AIO family

### 2.1 Objects, zones, ids

| item | size | zone (`malloc` bucket) | type tag |
|---|---:|---:|---|
| AIO object | `0x30` | 64 | `0x81cf5f40` |
| request header (`reqhdr`) | `0x58` | 128 | `0x81cf5e60` |
| queue entry (`qe`) | `0x58` | 128 | `0x81cf5df0` |
| descriptor copy | `n*0x28` | 64 | `0x81cf5d80` |
| common / cred holder | `0x30` | 64 | `0x81cf5ed0` |
| queue pointer array | `n*8` | 16/32 | `0x81cf5f40` |

`_aio_submit_cmd` = `0x805ba970` (sysent 669), `_aio_multi_delete` = `0x805b81f0`
(sysent 662), `_aio_multi_wait` = `0x805b8ae0` (663), `_aio_multi_poll` =
`0x805b98f0` (664), `_aio_multi_cancel` = `0x805b9f80` (666).

Id table (`proc+0xc48`): entry stride `0x30`; `+0x00` pointer to the `sx`; `+0x10`
object pointer; `+0x18` lookup-owner token; `+0x20` type; `+0x22` busy; `+0x24`
next-free/generation spill; `+0x26` state (1 free, 3 live); `+0x28` 16-bit
generation. Handle = `(gen & 7) << 13 | slot13` (`0x805a2620` compares it).

`id_free` `0x805a2570`: `state=1`, `[0x24]=next_free`, list head `[0x224]=slot`,
`live--`, **`[0x28]++`** (16-bit, 3 bits observable), `data=0`.
`id_alloc` `0x805a2020` reuses the LIFO slot list. The **reuse** path
(`state==1`, `0x805a2253`) preserves `[0x28]` and only flips state 1→2→3, so a
freed slot keeps counting generations across reallocations; only a never-used
slot is initialised with generation 0 (`0x805a224a`). The returned handle is
`((*(u32*)(entry+0x28) & 7) << 13) | slot` (`0x805a22d5`). Eight frees of the
same slot therefore wrap the handle back to a previous value.

### 2.2 `aio_multi_delete` (14.00) — instruction-level

Per id (`id = handle | sub<<16`), after copyin of the id array:

```
0x805b851f  call id_lookup_shared(0x805a2620)      ; S on entry->sx
0x805b853b  movsx eax,[obj+0]                      ; count (S16)
0x805b853e  cmp   sub,eax ; 0x805b8541 jge -> EINVAL  ; #1 sub<count
0x805b854c  call  0x805a2560                       ; "busy?" bit (entry+0x22)
0x805b85ec  rax = obj->0x28 ; r14 = queue_ent[sub]
0x805b8656  eax = [reqhdr+8] ; add -3 ; cmp 2      ; state in {3,4}
0x805b8673  mtx_lock_flags(reqhdr+0x20, 0x80000)
0x805b868a  cmp byte [reqhdr+0xc],0 ; je busy      ; completed != 0
0x805b86bc  cmp qword [reqhdr+0x50],0 ; jne busy   ; no waiters
0x805b86f2  mtx_unlock_flags(reqhdr+0x20, 0x100000)
0x805b8733  cmp dword [reqhdr+4],0 ; jne skip     ; remaining == 0
0x805b873d  cmp byte [reqhdr+0xc],0 ; je skip      ; completed != 0 (recheck)
0x805b8747  call id_release(0x805a25f0)            ; *** S dropped ***
0x805b8760  call id_lookup_exclusive(0x805a29e0)   ; *** X re-acquired ***
0x805b8765  if (obj2 == NULL) -> per-id error
0x805b8787  cmp word [obj2+2],1 ; jne -> live-- path
0x805b8792  if (queue_ent2[sub] == NULL) -> release, no free
0x805b8859  for (i=0;i<obj2->count;i++) free_queue_entry(queue_ent2[i])
0x805b8971  obj2->queue_ent[sub] = 0
0x805b8983  free(obj2->reqhdr_array)
0x805b898c  free(obj2->descriptor_array)
0x805b899d  free(obj2->queue_ent_array)
0x805b89b1  free(obj2)
0x805b89c7  id_free(idtable, handle, entry)
0x805b89d0  id_release(entry)                      ; X dropped
```

There is **no comparison of `obj2` with the object seen in phase 1**, and **no
re-validation of `reqhdr`, `completed`, `remaining` or `sub < obj2->count`** in
phase 2. The only phase-2 guards are `obj2->live == 1` and
`queue_ent2[sub] != NULL`.

### 2.3 The window, and why it is not tiny

Phase 1 releases S at `0x805b874b`; phase 2 calls `id_lookup_exclusive` at
`0x805b8760`, which inside `0x805a29e0` takes the idt mutex, sets the owner token,
drops the idt mutex and then calls `sx_xlock(entry->ref)`.

If another thread `B` is already inside its own phase 2, A blocks on `sx_xlock`
for the whole duration of B's free block (several `free()` calls, `fdrop`s and
`id_free`). A can also block on the idt mutex (`idt+0x218`) inside
`id_lookup_exclusive`. Either way A is asleep across B's syscalls. `sx` allows
barging: B returns to user mode and re-enters `aio_submit_cmd`/
`aio_multi_delete`, re-acquires before the woken A is scheduled, and repeats.
Eight complete free/reuse cycles of the **same slot** wrap the 3-generation-bit
handle back to the value A still holds.

The exact winning condition is a starvation race, not a deterministic sequence:
A performs **one** lookup at `0x805b8760`, and a generation mismatch makes it
return 0 (delete fails, no free). A wins only if that single lookup lands while
the slot is live with the wrapped handle (`(gen&7)<<13|slot == A's handle`,
state 3, type 0x160), i.e. B must have completed its 8th install and A must not
have been scheduled during any of B's free/lookup gaps. On a single CPU with B
looping syscalls and A asleep, this is the usual sx/idt barging starvation; the
higher the CPU count, the more the race becomes symmetric and the lower the
per-attempt probability. This is the Prolapse mechanism; it is a timing win, but
the window is "A asleep across all of B's cycles", not two instructions.

The slot is trivially reusable in a LIFO order: free the slot with one delete,
re-create it with `aio_submit_cmd`, repeat. `count == 1` / `live == 1` is
guaranteed for every **single-mode** submission (`cmd & 0x1000 == 0`):
`_aio_submit_cmd` does `mov ax,1` at `0x805bad63` and stores it as both count
(`0x805bad79`) and live (`0x805bad75`) even when the object carries `n`
sub-requests; the `n` queue entries share one reqhdr whose
`n`/`remaining` are `n` (`0x805bac7b`/`0x805bac7e`) and whose state is 1
(`0x805bac82`).

### 2.4 What the UAF actually frees (the primitive)

In the `count == 1` branch (`0x805b87e2`), phase 2 does **not** check that the
queue entries are completed, and `free_queue_entry` (`0x805bc7c0`) does not
unlink them from anything:

```
0x805bc7c0  if (qe->0x28) warn "split info"
0x805bc7ea  file = qe->0x40
0x805bc7f8  lock xadd [file+0x28], -1 ; if 1 -> fdrop(file, td)
0x805bc814  qe->0x40 = 0
0x805bc826  free(qe)                                ; zone 128
```

The entry stays linked in the engine's pending TAILQ (head at
`engine + 0x40 + cmd*0x10`, next/prev at `qe+0x48`/`qe+0x50`; insert helper
`0x805bcd70`; the aiod dequeues at `0x805bd720..0x805bd9fc`). When the aiod
reaches the freed node it uses:

| qe field | aiod use | address |
|---|---|---|
| `+0x40` | `struct file *`: `lock xadd [file+0x28],-1`, `fdrop` if 1 | `0x805be219..0x805be233` |
| `+0x10` | descriptor pointer; reads `[desc]`, `[desc+0x18]`, `copyout(...,[desc+0x18],0x10)` | `0x805be032..0x805be0ea` |
| `+0x20` | reqhdr pointer: `mtx_lock(reqhdr+0x20)`, `dec [reqhdr+4]`, sets `[reqhdr+8]`, walks `[reqhdr+0x50]` | `0x805be1da..0x805be2b1` |
| `+0x08` | engine token compared by the list sort | `0x805bd3b0` list walk |

Reclaim: `qe` is `malloc(0x58)` = **zone 128**. A 128-byte user-controlled
allocation in that zone is reachable (documented tool: `IP_MSFILTER` with
`numsrc=1` transiently mallocs 128 bytes of user data — AGENT §11.5). A
controlled `qe+0x40` turns the aiod's `fdrop` into an arbitrary `[ptr+0x28]`
decrement and, when the count hits 1, a `struct file` release through the fake
`f_ops`; a controlled `qe+0x20` turns the reqhdr mutex/field writes into a
controlled-pointer write. `qe+0x10` only reaches `copyout`-checked user VAs.
The reqhdr (`malloc(0x58)`, zone 128) and the object (`malloc(0x30)`, zone 64)
are freed in the same block, so they are separate reclaim targets.

### 2.5 Reachability

- All Sony AIO numbers have `libkernel_web` stubs and the 14.00 handlers have no
  credential gate (unlike POSIX AIO, §2.7). `aio_init(670)` is optional; the
  per-appid engine is created lazily by `0x805bbd30(1)`.
- Needed: `aio_submit_cmd(669)` + `aio_multi_delete(662)` on a single-mode object
  with a valid fd/descriptor, plus at least two threads (or one thread plus the
  aiod) to win the S→X gap. `pthread_create`/`thr_new` is confirmed on device.
- `sub = 0` is enough: phase 1's `sub < count` is against the *old* object, and
  the new single-mode object has `count=1`, so `queue_ent2[0]` is in bounds.
- No `fork`, no capability, no devkit boot mode is required by the 14.00 body.

### 2.6 Other AIO paths — closed, with the check that closes them

- **`aio_multi_poll` (664) and `aio_multi_wait` (663) are the only non-delete
  writers of `reqhdr->completed`**: poll `0x805b9e36`, wait `0x805b932a` and
  `0x805b97c4`. All three are inside `state >= 3` branches, and all three run
  under the reqhdr mutex (poll locks at `0x805b9dea`, unlocks at `0x805b9e51`).
- **The completion writes state last, under the same mutex**: aiod
  `0x805bd3b0` locks `reqhdr+0x20` at `0x805be1fc`, decrements `remaining`
  (`0x805be205`), sets `qe->0x38=3` (`0x805be209`), drops the file
  (`0x805be219..0x805be233`), then sets `reqhdr->state` (`0x805be258`) and walks
  the waiter list (`0x805be25c`). The qe is not touched after state is published.
  Therefore `state∈{3,4} && remaining==0 && completed` (delete phase 1) implies
  the completion is done with the qe **in the same-object case**.
- **Cancel** `0x805bcac0` takes the per-command mutex
  (`engine+cmd*0x20+0xd8`), finds the qe in the pending TAILQ
  (`engine+cmd*0x10+0x40`), sets `qe->0x38=4`, and **unlinks it** before
  returning (`0x805bcb41..0x805bcc35`). The later re-queue loop
  (`0x805ba6d7..0x805ba829`) walks a different list pair and re-inserts only
  qes it pops from the `engine+0x80` lists; the cancelled qe is no longer in a
  submit list.
- **`aio_submit_cmd` error path**: it can only fail after `id_install` at the
  id-array `copyout` (`0x805bc360`). Submission (`0x805bc3b0`) never returns an
  error (per-entry failures are recorded in `qe+0x30` and the loop continues),
  so the "free a partially submitted object" path is dead. On the copyout
  failure it re-looks up X (`0x805bafc1`), calls `id_free` (`0x805bafd3`),
  releases X (`0x805bafdc`), *then* frees the object. That is safe: after
  `id_free` the slot is state=1/data=0 and no other syscall can have a reference
  (X excluded all shared holders).
- `aio_get_data(665)`/`aio_create(668)`/`aio_submit(661)` are `syscall(0)`
  stubs; `get_aio_debug_*` use `id_lookup_index` (`0x805a2830`), which does take
  the shared sx and validates state/data, so they cannot see a freed object.
- The Relapse patch is present: after every `set_waiter` link attempt the code
  re-reads `reqhdr->state` and refuses to link if it became ≥3 (14.00 label
  `0x805b92a3`, "already changed to completed"). The unlink loop holds the
  reqhdr mutex while walking `reqhdr+0x50`.

### 2.7 Oct 27 oracle — the delete body is **not** identical

`dump/../tmp_diff/syscall_match.json` gives 662: 14.00 `0x805b81d0`, Oct
`0x805b8680`. Both front stubs are 8-byte `jmp`s (that is the part that is
instruction-identical). The bodies differ:

```
Oct body 0x805b86a0:
0x805b8bfc  mov r14,[rax]                 ; token = *obj  (obj+0 is a u64 token)
0x805b8bff  call 0x805a2aa0               ; drop the phase-1 lock
0x805b8c14  call 0x805a2e90               ; new exclusive re-lookup
0x805b8c26  cmp [rax],r14 ; jne 0x805b8d51 ; *** identity check ***
0x805b8c2f  mov rcx,[rax+0x30]            ; queue_ent (layout +0x30)
0x805b8c37  movzx esi,word [rax+0xa]      ; live (layout +0x0a)
```

The new id-table helpers (`0x805a2aa0/2ad0/2a10/2a20/2e90`) do not exist at
those VAs in the 14.00 image; the Oct build replaced the whole S→X protocol, not
just added a comparison. This is the 14.20 "Prolapse" fix shape described in
`research/kernel_landscape_1400.md` §1.1.

**Consequence for the addendum:** a 14.00 chain based on the AIO delete cannot
run unchanged on Oct 27. If the operator's Oct 27 test really succeeded, either
(a) the Oct image in `dump/kernel.elf` is not the kernel that ran, or (b) the
chain uses one of the AIO paths in §2.6, all of which I traced clean, or (c) the
chain is not AIO. Re-verify the Oct 27 run against the token check: a delete-based
trigger should return success-but-no-free (the `0x805b8792` no-op shape) rather
than freeing a live object.

### 2.8 `aio_mlock` (688) — the ungated AIO entry

`0x80da7150` is three instructions: `FUN_80da5800(td, arg0, 4)`. Unlike every
other POSIX AIO entry, it has **no `cap_check(0x2ab)`**. Op 4 takes a distinct
branch in `0x80da5800` (`0x80da5cd1`) into `0x80da5f80`, which links a `kaiocb`
into the per-process POSIX AIO list and calls `0x80da66e0`; the work function
`0x80da6070` calls `vm_map_wire` (`0x80cde9d0`) on the request's address/length.
So WebContent can wire arbitrary own-map memory through 688 and populate the
POSIX `kaioinfo`. Whether that alone yields a lifetime bug is **not established**
here: the reaping syscalls (`aio_return`, `aio_error`, `aio_suspend`,
`aio_cancel`, `aio_waitcomplete`) are all `0x2ab`-gated, so the object can be
created but not normally reclaimed/observed from the sandbox. This is the one
AIO door left open for a follow-up static pass (op 4's `kaiocb` lifetime vs. the
ungated submit only).

---

## 3. VM / mmap family — closed, with the check

**Page size is 16 KiB** (`PAGE_SHIFT 14`) everywhere below.

| syscall | handler / core | why no UAF |
|---|---|---|
| `mmap` 477 | `0x80cdd960` → core `0x80cdd9d0` | `MAP_FIXED` bounds re-checked in `vm_map_insert` `0x804d25e0`; name-list read uses fault-safe `fuword64` `0x80990200` and only *values* in `[proc+0x5a0, proc+0x5a8)`; `vm_map_set_name` `0x804dae50` → `0x804d2350` does `strlcpy(entry+0x150, name, 0x20)` — the name is **copied into the entry**, not stored by pointer, so the stack `"anon:%012lx"` buffer cannot dangle |
| `mmap2` 725 | `0x80cde080` → same core | 7th arg is an enum `<4`, not a length (re-confirmed); no separate lifetime |
| `munmap` 73 | `0x80cde150` → `0x804d10e0` | `next = entry->next` is read before `vm_map_entry_delete`; if an in-transition entry makes the map drop its lock, the code compares the internal counter (`map+0x1c0`, incremented by `vm_map_lock` `0x804ce200`) and re-looks-up before touching the entry. Re-read on the Sony decomp of `0x804d10e0` (same `iVar8+1 != [map+0x1c0]` idiom as 11.4 `vm_map_delete`) |
| `mprotect` 74 | `0x80cde2c0` → `0x804d3e80` | `vm_map_wait_busy` (`0x804ce890`) runs before the lookup; in-transition entries restart the whole call; the protection pass does not drop the map lock |
| `madvise` 75 | `0x80cde3a0` → `0x804d63f0` | read lock (behav 3–5) or write lock (0–2, 6–9) is held across `pmap_advise`/`vm_object_madvise`; the only unlock is at the end. `MADV_PROTECT(10)` goes to `kern_procctl` (`0x80d09080`) and is priv-gated |
| `mlock` 203 / `mlockall` 324 | `0x80cde9d0` / `0x804d6e50` | `vm_map_wire` drops the map lock per page fault and, on re-lock, does `if (iVar15+1 != map->nentries/timestamp)` then `vm_map_lookup_entry(map, saved_start, &e)` and restarts from the returned (live) entry. The range/`end` bookkeeping uses the saved start, not the stale pointer. Missing global wired-page limits remain a DoS only |
| `munlock` 204 / `munlockall` 325 | `0x804d69b0` | same `iVar3+1 != [map+0x1c0]` re-lookup after `vm_map_unlock_and_wait` (`0x804ceaf0`), then the loop starts from the lookup result |
| `msync` 65 | `0x80cde090` → `0x804d78e0` | takes `vm_object_reference` `0x8066a4a0` at `0x804d7c5c` **before** `vm_map_unlock_read` at `0x804d7c7a`; calls `vm_object_sync` `0x8066bb30`; deallocates `0x8066a520` at `0x804d7cf9`; re-locks and, if `iVar4 != [map+0x1c0]`, re-looks-up at `0x804d7d7b` before continuing. The submap branch reads `tentry` after a `lookup_entry` that returns the previous entry on miss (live), and user maps cannot contain submaps |
| `mincore` 78 | inlined in `0x80cde460` | read-locks the map (`0x804ce5a0`), `subyte` (`0x804614b0`) after dropping the read lock (`0x804ce5f0` at `0x80cde7dc`), then re-locks and compares the generation at `0x80cde935`; on change it restarts the scan. `object` is unlocked before the map lock is dropped (`0x809e38f0` at `0x80cde7c5`) |
| `shm_open` 482 | `0x80a1c0d0` | `malloc(0x400)` name buffer; on every path that stops using it, `free` (`0x80a1c2c9`, `0x80a1c43b`, `0x80a1c4a6`) is the last use. Node/object looked up under the namespace `sx` (`0x83cb04e0`); the found object gets a reference (`0x80a1bea0`) before the name is freed. WebContent also hits the `0x80811260` authid predicate, which returns an error class for the denied ids |
| `shm_unlink` 483 | `0x80a1c560` → `0x80a1c720` | same 0x400 buffer; found node is unlinked, `obj+0x78=0`, object ref dropped (`0x80a1be10`), name and node freed; buffer freed at `0x80a1c6ff` after the call returns. Object refcount is separate from the name node |
| `batch_map` 548 | `0x80ce13b0` | op-4 nodes are a singly-linked list; the flush helper `0x80ce1900` always walks and frees the whole list **and clears `*head=0`**, on both success and error. A gate failure (`0x808114f0`/`0x80811530`) returns before the flush and leaks the list (0x28 UMA objects) — DoS only. `n` is unbounded (known DoS); descriptor copyin is 64-bit-indexed and range-checked |
| `mmap_dmem` 628 | `0x80ce2a90` | `0x808114f0` + `0x80811530` + `0x80811260` authid/cred gates; `batch_map` op0 reaches the same gates. Type-`0x0b` blockpool entries therefore cannot be created from WebContent |
| `free_stack` 620 | `0x80ce2980` | closed: anon-page UAF, DEFAULT-pool FIFO tail, no reachable reclaim. Not reopened here |

`vm_map_insert` `0x804d25e0` allocates an entry with `vm_map_entry_create` and
merges neighbours by freeing `prev`/`next` (never the entry being iterated), so
the callers' `entry` pointer stays valid. `vm_object_deallocate` /
`vm_object_collapse` are only reachable here through the stock COW-on-write and
entry-delete paths; `obj_zone` is a dedicated UMA zone, so a freed `vm_object`
cannot be reclaimed with attacker bytes (a new object is kernel-initialised) —
even a hypothetical stale object pointer would be a type/`ops` confusion, not a
directly controlled UAF. No deviation from 11.4 was found in these cores.

---

## 4. Thread / ucontext family — closed, with the check

`tdfind` = `0x80dbacf0(tid, pid)`:
- idt-style hash lookup by `tid`; then `mtx_lock(proc+0x148)` (`0x80dbad6b`),
  rejects a proc with `[proc+0xb8]==0`, **returns the `td` with the proc mutex
  still held** on success (no unlock on the success path). `thread_exit` /
  `thread_unlink` run under the same proc mutex, so the returned `td` cannot be
  freed until the caller drops it.

| syscall | body | lifetime argument |
|---|---|---|
| `thr_create` 430 | `0x80640700` → `0x80640940` | copies a 0x500 user struct, then `thread_alloc` `0x80db9380` (uma_zalloc, flags 0) and `memset(td+0xe4, 0, 0x2cc)` at `0x80640a4c`; `td+0x3d8/0x3e0/0x3e8` are explicitly zeroed at `0x80640a86..0x80640a9e` (this covers the deferred-map-entry pointer), so a reused thread cannot inherit a stale `td_map_def_user` list |
| `thr_new` 455 | `0x806407f0` | requires `param_size <= 0x68`, memsets the 0x68 stack copy, copies optional 4-byte and 0x20-byte blocks, then the same create core |
| `thr_exit` 431 | `0x80640e00` → `0x80640e50` | `umtx` cleanup (below), optional `suword`/`kern_umtx_op` on the user `uaddr`, then the non-returning thread exit. It never stores a raw `td` in a user-visible object |
| `thr_self` 432 | `0x80640dd0` | `suword32(user_ptr, td->td_tid)` via `0x80461350`; no pointer |
| `thr_kill` 433 / `thr_kill2` 481 | `0x80640f70` / `0x80641100` | `tdfind` + proc mutex held; builds a `ksiginfo` on the stack; the target is only used while the mutex is held |
| `thr_suspend` 442 | `0x806412d0` | current thread with optional user timespec; no target `td` |
| `thr_wake` 443 | `0x806414b0` | `tdfind`; sets `td+0xee |= 8` / `td+0xe6 |= 0x10` and `wakeup` while the proc mutex is held |
| `thr_suspend_ucontext` 632 | `0x80641810` | `tdfind` → `thread_lock` `0x806d01a0`, sets `td+0x400`, flags; unlocks td then proc. No user buffer/pointer stored |
| `thr_resume_ucontext` 633 | `0x80641a40` | same pattern; self-id shortcut before the lookup |
| `thr_get_ucontext` 634 | `0x80641b20` | `tdfind` + `thread_lock`; the ucontext is produced into a **0x500 kernel stack buffer** (`memset` at `0x80641c76`, `0x80c1c460` at `0x80641c87`), the td/proc locks are dropped, and only then is the stack buffer copied out (`0x4c0` bytes, `0x80641cd8`). The copyout does not reference the `td` |
| `thr_set_ucontext` 635 | `0x80641d70` | literally `mov eax,0x4e; ret` = ENOSYS |
| `thr_set_name` 464 / `thr_get_name` 616 | `0x80641550` / `0x80641670` | name is copied into/out of `td+0x294` (0x20 bytes) under the proc mutex; `strlen` bounded to 0x1f before copyout |

`thr_exit` calls `0x80586b30(td, uaddr, 0x7fffffff, 0, 0)`. That is the umtx
wake path: it validates the address with `0x80586690`, takes the key, walks the
waiter hash, wakes up to 0x7fffffff waiters, and then
`vm_object_deallocate(key.object)` at `0x80586c3c`. The key holds a real
`vm_object` reference, so a concurrent `munmap` cannot free the pager under it.
This is the only place in the thread family where a user address selects a
kernel object, and it is reference-counted.

---

## 5. `_umtx_op` (454) — reachability caveat, not a finding

`sys__umtx_op` `0x80587480` dispatches `op = uap[1]` through an 8-byte function
table at `0xffffffff8119f3d0` (28 entries, ops 0..0x1b) guarded by a Sony CFI
range check (`0x80471ec8 - target`). **That table page is all zero in
`kernel_1400.elf`** (file offset `0xf9f3d0`, inside the R-only segment's
0xed0000..0x1040000 zero hole). The op→handler mapping therefore cannot be
recovered from this dump by table read; the handler cluster is
`0x80585000..0x8058c000` and the key/waiter machinery is
`0x80586690/0x80586b30/0x80587ed0`. `UMTX_OP_SHM` (op 25) was already closed
(patched since 8.00). No op-specific lifetime defect is claimed here; this is a
residual analysis gap caused by the uncaptured table page, not a negative proof.

---

## 6. Reclaim plan (for candidate A1) and what would falsify it

**Plan.** Reclaim a freed `qe` (zone 128) with controlled bytes during the
`aio_multi_delete` phase-2 → aiod-dequeue window. The documented 128-byte
user-controlled kernel allocation is `IP_MSFILTER` with `numsrc=1`
(`setsockopt`, transient); alternatives are any `malloc(0x50..0x80)` with a
copyin of user data in that zone. Place at the reclaimed `qe`:
`+0x40` = a kernel pointer whose `+0x28` dword is 1 (to force `fdrop`), or any
pointer to observe the decrement; `+0x20` = a pointer to a controlled 0x58 block
to steer the reqhdr mutex/`remaining`/`state` writes; `+0x10` = a pointer to a
fake descriptor whose `+0x18` is a user VA (copyout oracle). The aiod will walk
the freed node on the next submit/dequeue pass.

**Falsifiers (static, no boot):**
1. If `aio_multi_delete` phase 2 can only run with `obj2 == obj1`, A1 is dead.
   It can: phase 2's `id_lookup_exclusive` validates only the 16-bit handle
   (`0x805a29e0`: `(gen&7)<<13|slot == handle`, state==3, type==0x160), and the
   generation is 3 bits (`0x805a25c9` increments the 16-bit word; the lookup
   masks `&7`).
2. If the engine unlinks a qe before `state∈{3,4}`/`remaining==0` is visible,
   the `count==1` free of a pending qe is harmless. The aiod unlinks before it
   sets `qe->0x38=2` (`0x805bd720..0x805bd7d5`); a *freshly submitted* qe is
   therefore still linked with `state` 1, which is exactly what A1 frees.
3. If `sx`/idt cannot be barged and A cannot be starved across B's 8 cycles, the
   wrap cannot be won. FreeBSD `sx` allows a running CPU to re-acquire after
   `sx_xunlock` wakes a waiter, and the A-side is asleep in `sx_xlock_hard` (or on
   `idt+0x218`) while the B-side is running. This is the part that needs a timing
   measurement, not more disassembly. A's re-lookup is a single shot: if it sees
   a non-wrapped generation it returns 0 and the delete is a clean failure, so
   the race is "A must not be scheduled during B's 8 free/install gaps".

**Do not** run a destructive probe on the console for this without a panic-safe
plan: the expected first symptom of a stale qe in the aiod is a fault in
`0x805be219` (`fdrop` of a reclaimed `qe+0x40`) or a lock panic on a reclaimed
`qe+0x20`, i.e. a kernel panic, not a clean errno.

---

## 7. Evidence index

| Item | Value |
|---|---|
| image / base | `dump/kernel_1400/kernel_1400.elf`, text `0xffffffff80210000` @ `0x10000`; R `0xffffffff80ef0000` @ `0xcf0000`; RW `0xffffffff81c95000` @ `0x1a95000` |
| AIO delete 14.00 | `0x805b81f0`; S lookup `0x805b851f`; sub<count `0x805b853b`; state `0x805b8656`; reqhdr mutex `0x805b8673`; completed `0x805b868a`; waiters `0x805b86bc`; S release `0x805b874b`; X lookup `0x805b8760`; live==1 `0x805b8787`; qe null `0x805b8792`; free-all loop `0x805b8859`; free obj/arrays `0x805b8983..0x805b89b1`; id_free `0x805b89c7`; X release `0x805b89d0` |
| Oct delete (oracle) | `0x805b86a0`; token capture `0x805b8bfc`; new X lookup `0x805b8c14`; `cmp [rax],r14` `0x805b8c26`; abort `0x805b8d51`; layout count `+0x8`, live `+0xa`, queue_ent `+0x30` |
| id table | `id_alloc 0x805a2020`, `id_install 0x805a2520`, `id_free 0x805a2570`, `id_lookup_shared 0x805a2620`, `id_lookup_index 0x805a2830`, `id_lookup_exclusive 0x805a29e0`, `id_release 0x805a25f0`; gen mask `0x805a25c9`/`0x805a29xx` |
| AIO submit | `0x805ba970`; per-entry submit `0x805bc3b0`; pending insert `0x805bcd70`; free qe `0x805bc7c0`; aiod `0x805bd3b0`; completion mutex `0x805be1fc`; remaining-- `0x805be205`; qe done `0x805be209`; state `0x805be258`; waiter walk `0x805be25c` |
| AIO poll / wait / cancel | poll `0x805b98f0`, completed write `0x805b9e36`; wait `0x805b8ae0`, completed writes `0x805b932a`/`0x805b97c4`; cancel `0x805b9f80`, cancel helper `0x805bcac0` (qe→4 + unlink `0x805bcb48..0x805bcb7d`), re-queue `0x805ba6d7..0x805ba829` |
| POSIX AIO gate | `cap_check 0x80d052d0(cred,0x2ab)` at `0x80da6810/6980/6c00/6f90/70d0/7110/7170/74c0`; `aio_mlock 0x80da7150` → `0x80da5800` (op 4) → `0x80da5f80`, worker `0x80da6070` → `vm_map_wire 0x80cde9d0` |
| mmap name | `mmap` core `0x80cdd9d0`, rbp name-list `~0x80cdd9f0`, `fuword64 0x80990200`, `vm_map_set_name 0x804dae50` → `0x804d2350`, `strlcpy(entry+0x150)` at `0x804d2420` |
| VM locks | `vm_map_lock 0x804ce200` (+0x1c0, +0x1c4), `vm_map_unlock 0x804ce270`, `lookup_entry 0x804ce9b0`, read lock `0x804ce5a0`, read unlock `0x804ce5f0`, `unlock_and_wait 0x804ceaf0`, `wait_busy 0x804ce890`, `vm_object_reference 0x8066a4a0`, `vm_object_deallocate 0x8066a520`, `vm_object_sync 0x8066bb30` |
| munmap | `sys_munmap 0x80cde150`, lock `0x804ce200` at `0x80cde1bd`, core `0x804d10e0` at `0x80cde1cb`, unlock `0x804ce270` at `0x80cde232` |
| msync | handler `0x80cde090`, body `0x804d78e0`; ref `0x804d7c5c`, unlock `0x804d7c7a`, sync `0x804d7cdf`, dealloc `0x804d7cf9`, re-lookup `0x804d7d7b` |
| mincore | handler `0x80cde460`; read lock `0x80cde4d2`, lookup `0x80cde4eb`, pmap `0x80cde5b4`, subyte `0x80cde80d/827`, unlock `0x80cde7dc`, re-lock+gen check `0x80cde935` |
| mlock / wire | `0x804d6e50`; relock/gen check lines `iVar15+1 != [map+0x1c0]`, re-lookup |
| shm | open `0x80a1c0d0`, unlink `0x80a1c560`, unlink core `0x80a1c720`, ref `0x80a1bea0`, dealloc `0x80a1be10` |
| batch_map | `0x80ce13b0`, flush `0x80ce1900` (`*head=0` on both paths), node zone `0x83e37278` (item 0x28) |
| thr | `thr_create 0x80640700`, `thr_new 0x806407f0`, create core `0x80640940`, `thr_exit 0x80640e00/0x80640e50`, `thr_kill 0x80640f70`, `thr_kill2 0x80641100`, `thr_suspend 0x806412d0`, `thr_wake 0x806414b0`, `thr_set_name 0x80641550`, `thr_get_name 0x80641670`, ucontext `0x80641810/0x80641a40/0x80641b20/0x80641d70`; `tdfind 0x80dbacf0`; `thread_alloc 0x80db9380`; `thread_lock 0x806d01a0`; `mtx_unlock 0x806cfe20` |
| umtx | handler `0x80587480`; op table `0xffffffff8119f3d0` (zero page in this dump); key/waiter `0x80586690`, `0x80586b30`, `0x80587ed0` |
