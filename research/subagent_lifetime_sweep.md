# Deterministic lifetime sweep — PS5 14.00 kernel (WebContent-reachable Sony surfaces)

**Status:** static only, 2026-12-01. No hardware, no network, no commits.
**Image:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, `J03984597`).
`TEXT_BASE 0xffffffff80210000`, text file offset `VA − base + 0x10000`;
R/O `0xffffffff80ef0000` @ `0xcf0000`; RW `0xffffffff81c95000` @ `0x1a95000`.
**Inputs:** `dump/sysent_1400.csv`, `dump/ghidra_out/syscalls/*.c`,
`dump/tmp_audit/out/*.c`, `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js`.
**Method:** hand read of the `idt` primitive (`0x805a2020/2520/2540/2560/2570/25f0/2620/29e0`),
the name registry (`0x80ba2af0/2ac0/2af0/3000/2c90`), the evf/osem wake/drain cores,
`vm_object_madvise` (`0x8066bfe0`), the blockpool cores, physhm (`0x80b2a790/80b2b230`),
the netcontrol slot table, and the socket free funnel (`0x807107c0`). All addresses are
static VAs.
**Question:** *deterministic* UAF / double-free / stale-pointer, not timing windows:
an unconditional free that leaves a pointer in a persistent structure, an error path
that frees twice or frees-then-uses, and refcount under-counts.

---

## 0. Summary

| Rank | Syscall(s) | Handler | Class | Free site | Determinism | Reach from WebContent |
|---:|---|---|---|---|---|---|
| 1 | `blockpool_map/unmap/batch/move` 0x28e/0x28f/0x291/0x2a1 | `0x80bb7700`, `0x80bb7fa0`, `0x80bb80d0`, `0x80bb9400` | Page index derived from `addr − entry->start` only; `entry->offset` ignored; range checked against the map entry, never the object page array. OOB read of the u32 page array, OOB RMW of the bitmap, and **free of physical pages taken from OOB array slots** (`0x80bb6b71`, `0x80bb6d95`) | `0x80afdc50` (page-queue free), from `0x80bb6710` core | Fully deterministic given a type-`0x0b` mapping; no race | **gated** — needs `mmap_dmem` (authid); see `blockpool_analysis.md` |
| 2 | `free_stack` 0x26c | `0x80ce2980` | User controls the address of the `vm_map_entry`; `entry->object` (union with `sub_map`) is passed unchecked to `vm_object_madvise(..., MADV_FREE)`. **Correction to prior audit:** the callee is `vm_object_madvise` (`0x8066bfe0`), not `vm_object_page_remove`; no immediate page/object free | page-queue path `0x80db4ef0` @ `0x8066c252`; object lock `0x8066c011` | Fully deterministic (no args, address from `tf_rsp`) | stub present; no cred check |
| 3 | `netcontrol` 0x63, cmds `0x20000003/0x20000007/0x20000024` | `0x80738670` → `0x80cf40a0` | Three-slot table stores a **bare `struct socket *`** (`0x80cf3d67`) plus one file ref that only `unregister` drops; consumers load the slot under the lock and then use it after unlock (`0x80cf3b40` → `0x80cf3bac` → `0x80cf3c05`). `unregister` does a **double `fdrop`** (`0x80738daa`, `0x80738dcc`). Oct 27 build rewrote all slot helpers to hold `struct file *` + `fhold/fdrop` | `uma_zfree(socket_zone)` at `0x8071017c` (`sodealloc` `0x807107c0`) | Slot contents deterministic; socket death is protocol-driven (SS_PROTOREF/FIN) or cross-process | stub 0x1d570; unprobed |

The negative results (§5) are as important as the candidates: **evf, osem, namedobj,
blockpool_open, physhm, thr_get_name and the kqueue knote free path are clean** under a
deterministic-lifetime reading. Details and proofs below so the negatives are auditable.

---

## 1. Shared lifetime primitives (verified, used by every family)

### 1.1 `idt` (per-process handle table `proc+0xc48`)

`0x805a29e0` and `0x805a2620` are **lookups with an exclusive/shared lock**, not removals:

* handle = `((entry[+0x28] & 7) << 13) | slot`; rejected when `handle >= 0x10000`;
* `entry[+0x20]` is a 16-bit type compared against the caller's type (`0xffffffff` = wildcard,
  never used by a reachable caller);
* on success `*out = entry` and the per-entry `sx` (`entry[+0x00]`) is held; the caller must
  call `0x805a25f0`;
* removal is a separate call, `0x805a2570(idt, handle, entry)`, which sets
  `entry[+0x26]=1`, pushes the slot on the free list, bumps the 3-bit generation and
  **zeroes `entry[+0x10]` (the object pointer)**.

Type constants in the *process* table (`proc+0xc48`): evf `0x110`, osem `0x120`,
namedobj `0x1000|subtype`, AIO `0x160`; `dynlib_unload_prx` (`0x80553510`) performs an
exclusive lookup of `0x2000` in the same table, and the global tables use `0x2000` (budget,
`0x838c4bd8`), `0x8001/0x8004` (IPMI), `0x8010` (app objects, `0x827a4530`).
Namedobj's range `0x1000–0x1fff` is disjoint from evf/osem/AIO and from `0x2000`/`0x8001`/`0x8010`,
so the user-chosen subtype cannot select another family (§5.3).

### 1.2 Name registry `0x83de5a78`

`0x80ba3000` returns the object **with the registry rwlock held**; the caller increments the
object refcount and calls `0x80ba2ac0` to unlock. `0x80ba2c90` unlinks the node and frees it,
returning with the lock held. This is what serialises `delete` against `open`.

### 1.3 evf/osem delete+free

`evf_delete` (`0x80dd8310`) and `osem_delete` (`0x80e3eb80`):

```c
lVar6 = 0x805a2620(idt, h, 0x110, &entry);      /* shared */
if (!lVar6) return ESRCH;
if (0x805a2560(entry)) { 0x805a25f0(entry); return EPERM; }   /* flag 1 = came from open */
0x80dd7e70(obj);                                 /* drain waiters, then free at 0 */
0x805a25f0(entry);
lVar6 = 0x805a29e0(idt, h, 0x110, &entry);       /* exclusive re-lookup */
if (lVar6) {
    name = entry[+8];
    0x805a2570(idt, h, entry);                   /* remove + zero entry->object */
    0x805a25f0(entry);
    if (obj->flags & 0x100) {                    /* named */
        0x80ba2c90(name, obj, 0x110);            /* unlink registry node */
        if (--obj->refcount == 0) { ... }
    }
    free(name); free(obj);
}
```

`evf_close` (`0x80dd8a80`) is the mirror image; the disassembly at `0x80dd8ad8` shows that a
**create** handle (`0x805a2560 == 0`) jumps to the unlock + `EINVAL` path at `0x80dd8b3e`
*without* calling `0x805a2570`, i.e. it does not remove the entry (no leak, no free).

---

## 2. Candidate 1 — `blockpool_*` page index / OOB physical-page free

This is the only candidate where a *free* consumes an attacker-influenced value without any
bounds relationship to the freed object. It is already documented in
`research/blockpool_analysis.md`; this section re-verifies the lifetime half (the free site)
and states the determinism precisely.

**Syscalls / handlers**

| # | name | handler |
|---|---|---|
| 654 | `blockpool_map` | `0xffffffff80bb7700` |
| 655 | `blockpool_unmap` | `0xffffffff80bb7fa0` |
| 657 | `blockpool_batch` | `0xffffffff80bb80d0` |
| 673 | `blockpool_move` | `0xffffffff80bb9400` |

**Index computation (`blockpool_unmap`, from `sys28f_blockpool_unmap.c`):**

```c
iVar6 = (int)(uVar1 - *(long *)(local_40 + 0x20)) >> 0x10;   /* addr - entry->start, 64 KiB */
0x80bb6400(vm_map, obj, entry->start,
           iVar6, (int)(uVar3 >> 0x10) + iVar6);             /* start, end */
```

and the only range check is `uVar3 <= entry->end - addr`. `entry->offset` is never read, and
there is **no comparison of `entry->end - entry->start` against `obj->size`** (the page-array
length, `obj->size/0x10000`).

**Free site (unmap core `0x80bb6710`):**

```
80bb6729  mov  r9,[rsi+0x190]        ; obj->bitmap
80bb6744  mov  rax,[rsi+0x160]       ; obj->page_array  (u32 phys numbers)
80bb675d  lea  rbx,[rax+r13*4]
...
80bb68bc  mov  esi,[rbx+r13*4]       ; <-- page number read from the array (slot index)
80bb6918  shr  esi,6
...
80bb6b71  call 0xffffffff80afdc50    ; pmap free of the list built from those pages
80bb6d95  call 0xffffffff80afdc50    ; second list (range tail)
```

`0x80afdc50` enqueues the `vm_page` structs on a per-domain queue — i.e. it returns the
physical pages to the allocator. A slot whose index is past `obj->size/0x10000` is read out of
the adjacent heap chunk and its 4 bytes are interpreted as a physical page number.

**Why it is a lifetime bug and not just an OOB read.** The same OOB slot is
(a) overwritten by `blockpool_map` with a new `phys|flags` value (`0x80bb7ccc`) and
(b) handed to PTE removal/free in `blockpool_unmap`. So a page that the kernel freed earlier
(and may have reallocated to another purpose) can be returned to the free list a second time by
`unmap`, and a page belonging to an unrelated allocation can be installed into user PTEs by
`map`. Both are double-free-of-physical-page semantics, deterministic for a chosen index.

**Determinism.** No race and no handle: the index is a pure function of the user VA/len and the
entry. The only uncertainty is whether a type-`0x0b` entry (and an over-long/offset mapping) can
be created — `mmap_dmem` caps `offset+len` at 20 GiB **without checking the container object's
`+0x88` size**, and DMEM resize/recreate paths exist. Reclaim of the adjacent chunk:
the page array is `malloc(N*4)` and the bitmap `malloc(S>>21)` (both general malloc), so a
4-byte OOB write lands in a normal `malloc` chunk.

**Reachability caveat.** All five handlers are uncredentialed, but they require an existing
`vm_map_entry` whose object has `obj[+0x9d] == 0x0b`; from WebContent `mmap_dmem` (0x274)
refuses at the authid check, so on a stock WebContent process `map/unmap/batch/move` return
`EINVAL` at the type gate. Rank 1 is therefore "real, deterministic, but gated" — the highest
-value target if a type-`0x0b` entry can be obtained (inheritance, a DMEM-capable helper, or an
independent mapping bug).

---

## 3. Candidate 2 — `free_stack` (0x26c), and a correction to `audit_sony_objects.md`

**Handler:** `0xffffffff80ce2980` (syscall 620, narg 0, libkernel_web stub `0x1b5b0`).
No credential, capability, fd or handle check.

```c
vm_map = td->td_proc->vmspace;                        /* [proc+0x200] */
addr   = (tf_rsp - 0x80) & ~0x3fff;                   /* tf_rsp at td_frame+0x100 */
vm_map_lock(vm_map);
if (vm_map_lookup_entry(vm_map, addr, &entry)) {
    npages = (uint)(addr - entry->start) >> 0xe;      /* 16 KiB pages */
    if (npages > 0)
        0x8066bfe0(entry->object,                      /* union with sub_map! */
                   entry->offset >> 0xe,
                   npages, 5);                         /* 5 = MADV_FREE */
}
vm_map_unlock(vm_map);
```

Instruction evidence (all verified):

```
80ce29de  sub  r14,[rax+0x20]        ; addr - entry->start
80ce29e6  shr  r14,0xe
80ce29ef  mov  rsi,[rax+0x58]        ; entry->offset
80ce29f3  mov  rdi,[rax+0x50]        ; entry->object / sub_map
80ce29fe  mov  ecx,0x5               ; advice = MADV_FREE
80ce2a0a  call 0xffffffff8066bfe0
```

**Correction.** `0xffffffff8066bfe0` is **`vm_object_madvise(object, pindex, end, advice)`**,
not `vm_object_page_remove`. Proof:

* it is called from the VM advise path `0xffffffff804d63f0` (`0x804d6647`, `0x804d6593`), which
  is the `madvise(2)` core (`sys 75` handler `0xffffffff80cde3a0` → `0x80cde3a0`);
* it dispatches on `advice == 3/4/5` (`MADV_WILLNEED/DONTNEED/FREE`), allocating a page for
  WILLNEED (`0x8066c111 call 0xffffffff80db2200`) and calling the page-advice helper
  `0xffffffff80db4ef0(page, advice)` otherwise (`0x8066c252`);
* `0x80db4ef0(page, 5)` clears the page's advice/busy bits and enqueues it via
  `0x80db48f0` (the `pmap`/page-queue enqueue with the `"Bad link in \"plinks.q\""` assert),
  it does **not** free the object and does not call `uma_zfree`.

So the prior statement "`vm_object_page_remove` … frees pages / drops dirty pages with
`OBJPC_NOSYNC`" (`research/audit_sony_objects.md` §3.1) does not hold. What remains real:

1. **Unchecked union.** `entry+0x50` is `vm_object_t object` *or* `vm_map_t sub_map`
   (`entry+0x60 & 2` = `MAP_ENTRY_IS_SUB_MAP`). `blockpool_map` performs both the sub-map test
   and the `obj[+0x9d] == 0x0b` test; `free_stack` performs neither. `vm_object_madvise` first
   takes a mutex at `object+0x18` (`0x8066c011`) and only afterwards checks
   `obj[+0x9d] <= 1 && (obj[+0xa1] & 0x20)`. For a sub-map that mutex word lands inside the
   `vm_map` header (`struct vm_map` starts with `struct vm_map_entry header`; `+0x18` is
   `header.right`), i.e. a lock/unlock write into the map's entry-tree root. That is a
   deterministic corruption *if* a sub-map entry exists in a user map (still unproven on 14.00).
2. **Range is `[off, 2*off)`.** `end` is `npages`, not the stack top, so the call touches the
   upper half of the stack object (pages above the current `rsp`). With advice `MADV_FREE`
   this asks the VM to reclaim live caller frames. This is a self-inflicted use-after-reclaim of
   the calling thread's own stack (DoS / stack corruption), not a cross-object free.

**Verdict.** Deterministic and uncredentialed, but the impact is much smaller than previously
rated: `MADV_FREE` on our own stack object, plus a sub-map type confusion. Keep it as a
"free-like primitive reachable with no gate", not as a `vm_object`/page double-free.

---

## 4. Candidate 3 — netcontrol slot table: bare `struct socket *` + double `fdrop`

**Syscall 99 (`netcontrol`, narg 4) → `0xffffffff80738670` → `0xffffffff80cf40a0`.**
The 0x2xxxxxxx command jump table is at `0xffffffff81b143a0`:

| cmd | target | effect |
|---|---|---|
| `0x20000003` | `0x80cf4418` | `0xffffffff80738c20` → slot **register** `0xffffffff80cf3cc0` |
| `0x20000007` | `0x80cf449d` | `0xffffffff80738d10` → slot **unregister** `0xffffffff80cf3dc0` |
| `0x20000012` / `0x20000025` | `0x80cf4462` / `0x80cf4481` | netevent entry copy (different table: `0x80557ac0` / `0x80558130`) |
| `0x20000024` | `0x80cf44b7` | peer link `A<->B`, `A+0x448 = B`, `B+0x448 = A` |

The slot-table *notify* helper `0xffffffff80cf3a70` is invoked from the same dispatcher at
`0x80cf47e1` (`rdi` = ifp, `esi = 8`, `edx = ecx = 0`). That call site is a basic block inside
the handler that is not one of the three jump-table entries decoded above, so the exact command
number that reaches it is unresolved; the helper itself is unambiguously the slot consumer
(`lea rdx,[rdi+0x570]` at `0x80cf3a88`, `mov rbx,[rcx+r15+8]` at `0x80cf3b40`).

**The persistent pointer.** `0x80cf3cc0` writes the socket pointer into the per-ifp
three-slot table (`ifp+0x570`, or the **global** table `0xffffffff83f018e0` when the ifindex
argument is negative):

```
80cf3d1b  cmp  [rax+8],r14          ; compare stored pointer
80cf3d67  mov  [rax+rdx+8],r14      ; *** slot->socket = fp->f_data ***
80cf3d73  mov  [r14+0x490],rbx      ; socket->ifp back-pointer
```

Nothing else in 14.00 stores a *reference* in the slot. Instead, `register` deliberately
leaks the caller's `fget` reference on success:

```
80738cc3  mov  eax,0
80738cc8  je   80738cee             ; (ret|dup)==0 -> success, do NOT drop
80738cca  lock xadd [r12+0x28],-1   ; failure/duplicate -> drop the fget ref
```

`unregister` then drops **twice**:

```
80738da1  test eax,eax
80738da3  jne  80738dc7             ; unregister failed -> skip first drop
80738daa  lock xadd [r12+0x28],-1   ; drop #1  (the ref leaked at register)
80738db4  jne  80738dc7
80738dbf  call 0xffffffff80937700   ; fdrop
80738dc7  lock xadd [r12+0x28],-1   ; drop #2  (the caller's fget ref)
80738dd6  jne  80738de7
80738de0  call 0xffffffff80937700   ; fdrop
```

Arithmetic: `fget` (`0x80937820`, `lock cmpxchg [file+0x28]`) gives +1, so a socket with one fd
has `f_count = 2` after register. Unregister: `fget` → 3, drop #1 → 2, drop #2 → 1. **Balanced
in the normal path**, which is why this is not the old Poopsploit double-free. The defect is
that the table's reference is a plain file ref with **no ownership relation to the socket**:
the slot stores `f_data` (the `struct socket *`), not the file.

**Stale-reference site (consumer).** `0x80cf3a70` (netevent apply/notify) loads the slot and
uses it after dropping the slot lock:

```
80cf3b40  mov  rbx,[rcx+r15+8]      ; socket from slot, lock held
80cf3b48  mov  [rcx+r15],rax        ; slot flags updated
80cf3bac  call unlock(0x83f01840)   ; slot lock dropped
80cf3bb1  ...                       ; ifp lock also dropped at 80cf3bc0
80cf3bce  mov  word [rbx+0x76],4    ; *** so_error write into possibly-freed socket ***
80cf3be1  mov  r13,[rbx+0x448]      ; *** so_peer read from it ***
80cf3bf4  test eax,0x1bc            ; so_rcv.so_flags
80cf3c05  call 0xffffffff80b2d650   ; uses rbx as struct socket *
80cf3c6e  call 0xffffffff80b2d650   ; and again for the peer (so_error = 0xa5)
```

`0x80b2d650` takes `so+0xf0`/`so+0x238` mutexes, reads `so+0x178`/`so+0x2c0` flags and can call
the `so_upcall` function pointer that is read from the (possibly freed) object.

**Free site.** `struct socket` is freed only in `sodealloc` `0xffffffff807107c0`:
`lock xadd`/`cmp` guards at `0x807107ca`, peer unlink at `0x807108ea`, and
`call 0xffffffff80644ab0` (`uma_zfree(socket_zone)`) at **`0xffffffff8071017c`**.

**Why the slot can outlive the socket.** The protocol, not `close()`, frees a TCP socket:
`soclose` takes `SS_PROTOREF` and returns; the socket is destroyed later by TCP input when the
peer FIN/RST completes the close (documented in `research/subagent_protoref_async_free.md` §0).
The slot's file ref keeps the *file* alive, but not the *socket*; `sodealloc` clears the
`so_peer` links and does **not** clear the netcontrol slot in 14.00 (`0x80cf3e90`
clear-by-socket is reached only from `0x80969d80` under a narrow `sock[+0x76] == 0xf1`
condition). So the sequence

```
netcontrol(ifindex, 0x20000003, &fd_S, 4)   /* slot->socket = S, ref leaked */
connect / accept, then close(fd_S)                     /* SS_PROTOREF: S survives for now */
/* peer FIN -> tcp_input -> sofree -> sodealloc: S freed at 0x8071017c */
netcontrol(ifindex, <cmd that reaches 0x80cf47e1>, buf, n)   /* 0x80cf3b40 loads S, 0x80cf3c05 uses it */
```

leaves a freed `struct socket` in a **persistent table** and consumes it in the same syscall
family, with no attacker race required for the table state — only for the moment the protocol
reaps S.

**Corroboration (Sony's own fix).** The Oct 27 build reworks exactly these helpers: the slot
stores `struct file *` (`0x80cf6387 mov [..],r15` where `r15 = fp`), `notify` gains
`lock add [rbx+0x28],1` / `fdrop` (`0x80cf60dc` / `0x80cf625d`), `unregister` gains `fdrop`
(`0x80cf6507`), clear-by-socket gains `fdrop` (`0x80cf662e`)
(`research/subagent_netcontrol_siblings.md` §1). That is a direct acknowledgement that the
14.00 bare-pointer slot is unsafe.

**Reclaim.** `struct socket` is a dedicated UMA zone, zeroed on alloc (`M_ZERO`), so a
reclaiming socket has `so_upcall == NULL` and the indirect call is skipped; the deterministic
effects on reclaim are the fixed `so_error = 0xa5` write (`0x80715d3c`) and
`mtx_lock`/`mtx_unlock` on `+0xf0`/`+0x238`. A general-malloc reclaim is not possible for the
socket itself.

---

## 5. Deterministic negative results (audited, not assumed)

### 5.1 evf/osem waiter drain is ordered correctly

`evf_delete` drains at `0x80dd7e70` (osem `0x80e3e6e0`): it takes the object mutex
`+0x20`, sets the `0x1000` dead bit, unlinks every waiter node, broadcasts the cv, then
`while (obj[+0x4c] != 0) msleep(cv=+0x28, mtx=+0x08)`, and only then returns.
The waiter core `0x80dd7500` decrements the waiter count **while holding the same mutex**:

```
80dd78fc  mov  eax,[r14+0x4c]
80dd7908  mov  [r14+0x4c],eax       ; waiters--
...
80dd79xx  call 0xffffffff806cf8a0   ; mtx_unlock(+0x20)
```

The drain cannot observe `waiters == 0` until the waiter has already released the mutex, and the
waiter touches no object field after the unlock. No free-during-wait window.

### 5.2 `evf_open`'s error path cannot free a registered object

`sys21c_evf_open.c` refcount++ under the registry lock, then on `id_alloc == -1` refcount-- and
frees the object/name if the count reaches 0. A named object's count is 1 (the create handle)
plus one per open, and the create handle (and therefore the registry node) is only destroyed by
`delete`, which removes the node first. So the count can never be 0 while the registry still
points at the object; on `id_alloc` failure it goes `1+1 → 1`. Verified for osem too.

### 5.3 namedobj type confusion is not reachable

`namedobj_delete` builds the type as `(uint16)subtype | 0x1000` (`sys22e`, `0x80ceca30`) and
`0x805a29e0` compares the **16-bit** `entry[+0x20]`. `|0x1000` makes the range `0x1000–0x1fff`,
which is disjoint from evf `0x110`, osem `0x120`, AIO `0x160`, dynlib `0x2000`, app `0x8010`.
The record (`0x18` bytes, `+0x10` uninitialised) is only freed by its own delete; there is no
consumer on 14.00. No cross-family select.

### 5.4 `blockpool_open` frees before publishing

The "publish-then-free" flagged by the automated scanner is a branch-ordering artefact.
`0x80bb5fbb jbe 0x80bb6033` takes the per-ptype-limit branch to `free(bp)` at `0x80bb604f`
**before** the list insert at `0x80bb5fe2–0x80bb5fe9`. On the insert path the object has
refcount 1 (`0x80bb5ff5 lock add [r14+0x58],1`) and the `fd_alloc` failure path drops it and
calls `0x80bb5da0`, which unlinks and frees. Clean.

### 5.5 physhm refcounts are balanced

`physhm_open` (`0x80b2a790`): a new tree node takes `seg[+0x14]++`; an existing-name open takes
a second `seg[+0x14]++` for the fd; losing the insert race drops the new node's ref
(`0x80b2b0f0`) and frees the node. `physhm_unlink` (`0x80b2b230`, tail) decrements
`seg[+0x14]` and only frees the segment (`0x8066a520` + `uma_zfree(0x83db6968)`) when it
reaches 0, i.e. **after** every open fd has closed. No unlink-while-open UAF.

### 5.6 thr_get_name / thr_get_ucontext

`0x80641670` copies the name into a stack buffer while the process/thread lock is held, then
unlocks and only touches the stack copy. `0x80641b20` does the same for the 0x4c0 context, and
re-looks-up the thread after releasing the lock. No pointer is used after release.

### 5.7 kqueue knote free loop

`kqueue_scan` `0x8051db50` frees a knote at `0x8051e05e` and then jumps to the loop head
`0x8051dee1`; `0x8051df53` re-loads the next knote from `[r14+0x10]`. The indirect call at
`0x8051e320` uses only the freshly loaded object. `kqueue_register` `0x8051a8b0` drops
`kn->kn_kevent` state on the `f_event` error path via `0x8051c940` before the knote can be
found again; `kqueueex` `0x8051b4c0` frees the kqueue only on the pre-`falloc` copyin error
path (self-linked head), never after publication.

### 5.8 Other families checked with no deterministic free+dangle

`budget_*` (global table, cred-gated), `acinfo_*`/`fgcinfo_*`/`end_app_mount` (entry `sx`
excludes the writer, `0x80c0a990` removes the id entry before freeing), `aio_*` waiter arrays
(freed after unlink, `0x805b9730`/`0x805b98bf`), `jitshm_*` (inert), `rdup` (cap-gated, bound
check sound), `get_paging_stats_of_all_threads/objects`, `sys2d7 aio debug`, `ipmimgr_call`
(frees only its own 0xa0 copy-in buffer).

---

## 6. What would change the ranking

1. A way to obtain a type-`0x0b` `vm_map_entry` in a WebContent vmspace (fork inheritance,
   `dmem_container` + `mmap_dmem` bypass, or a container-size mismatch) promotes rank 1 from
   "gated" to a deterministic physical-page double-free with a user-controlled index.
2. Proof that a user map can contain a `MAP_ENTRY_IS_SUB_MAP` entry promotes the `free_stack`
   union confusion from "self-stack MADV_FREE" to a `vm_map` header corruption.
3. A deterministic in-process way to force `sodealloc` on a *registered* socket (rather than
   waiting for the TCP peer) is the missing piece for rank 3; the slot state itself is already
   deterministic and Sony's Oct rewrite confirms the lifetime model was wrong in 14.00.

---

## 7. Address quick reference

| Item | VA |
|---|---|
| `free_stack` handler / callee / advice imm | `0x80ce2980` / `0x8066bfe0` / `0x80ce29fe` (`ecx=5`) |
| `vm_object_madvise` object lock / type test / page advice / enqueue | `0x8066c011` / `0x8066c08a`+`0x8066c094` / `0x8066c252` / `0x80db48f0` |
| blockpool map idx / OOB read / bitmap RMW / array write | `0x80bb78a2` / `0x80bb7a50` / `0x80bb7c9c` / `0x80bb7ccc` |
| blockpool unmap idx / core / page free | `0x80bb8082` / `0x80bb6710` / `0x80bb6b71`, `0x80bb6d95` → `0x80afdc50` |
| netcontrol handler / dispatcher / cmd table | `0x80738670` / `0x80cf40a0` / `0x81b143a0` |
| slot register / slot store / unregister double drop | `0x80cf3cc0` / `0x80cf3d67` / `0x80738daa`+`0x80738dcc` |
| slot consumer load / unlock / use | `0x80cf3b40` / `0x80cf3bac` / `0x80cf3c05`, `0x80cf3c6e` |
| `sodealloc` / `uma_zfree(socket)` | `0x807107c0` / `0x8071017c` |
| evf delete / drain / close / free sites | `0x80dd8310` / `0x80dd7e70` / `0x80dd8a80` / `0x80dd8b24`,`0x80dd8b2f` |
| osem delete / drain | `0x80e3eb80` / `0x80e3e6e0` |
| idt lookup / remove | `0x805a29e0`, `0x805a2620` / `0x805a2570` |
