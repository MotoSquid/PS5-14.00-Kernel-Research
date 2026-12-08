# Static audit — Sony object/lifetime syscalls, PS5 14.00 kernel

**Target:** `dump/kernel_1400/kernel_1400.elf` (unslid, `TEXT_BASE 0xffffffff80210000`)
**Corpus:** `dump/sysent_1400.csv`, `dump/ghidra_out/syscalls/sys*.c`, raw `objdump` of the
extracted text slice (`VA - 0xffffffff80210000 + 0x10000`).
**Mode:** static only. No hardware, no commits, no Ghidra (project lock in use).
**Date:** 2026-11-29

Addresses below are static VAs. "ISR" = in-scope (the families in the task).
Where the decompiler dropped an argument I re-read the call site in `objdump`; those
places are marked **[asm]**.

---

## 0. Summary

| Rank | Syscall | Handler | Bug class | Reachability | Confidence |
|---:|---|---|---|---|---|
| 1 | `free_stack` 0x26c | `0xffffffff80ce2980` | **Type confusion / unchecked union**: user-controlled `rsp` selects any `vm_map_entry`; `entry->object` is passed to `vm_object_page_remove()` with **no** `MAP_ENTRY_IS_SUB_MAP` and **no** `OBJT_*` check. Sibling code (`blockpool_map`) performs exactly those two checks. | no cred/cap check; libkernel_web stub present (`0x1b5b0`) | **medium-high** (path proven; submap presence in user maps unproven) |
| 2 | `blockpool_map/unmap/batch/move` 0x28e/0x28f/0x291/0x2a1 | `0x80bb7700` / `0x80bb7fa0` / `0x80bb80d0` / `0x80bb9400` | Page index is computed from the **user VA/len only** and indexes the u32 page-state array at `vm_object+0x160`; range is validated against the `vm_map_entry`, never against the object's page-array size. `entry->offset` is ignored in the index math. | no cred check; unprobed, stub present | medium |
| 3 | `namedobj_create/delete` 0x22d/0x22e | `0x80cec8b0` / `0x80ceca30` | User-controlled 16-bit **type** (`subtype | 0x1000`) stored in the shared id table; record is 0x18 bytes with `+0x10` uninitialised. Any consumer that casts the record (PS4 4.05 `namedobj_create_ex`) is a heap overflow → arbitrary free. | **confirmed reachable** (handle 0x9f on 14.00) | medium for the type field, **low** for exploitability (no consumer on 14.00; mdbg gated) |
| 4 | `rdup` 0x25b | `0xffffffff8093aff0` | Cross-process fd duplication; only gate is `cap_check(cred, 0x2ab)`. Duplicates any fd of a target pid into the caller. | cap-gated, unprobed | medium as privilege bug, low as memory corruption |
| 5 | `dmem_container` 0x24a (+`blockpool_open`, `mmap_dmem`) | `0xffffffff805d6a20` | Container index switch re-points `proc+0x5c4`, which is the selector for the physical/DMEM region used by blockpool/mmap_dmem → cross-application physical memory. | `cap_check(cred, 0x2ad)` | medium as design/priv bug |

**No memory-safety bug was found in `evf_*` / `osem_*`.** The waiter/refcount/lock
discipline is actually correct on 14.00 (delete/close drain waiters under the object
mutex and only free after the waiter count reaches zero; the name registry lock
serialises `delete` against `open`). Details and the code paths are in §3.1 so the
negative result is auditable.

`budget_*` is gated by credential bit 62 (`cred+0x60 >> 62`) and bit 61 / a magic
`cr_flags` value; `jitshm_*` is credential-gated and was measured as `EPERM` on
14.10/14.00. Both are therefore not usable from WebContent without a cred bug.

---

## 1. Shared infrastructure (needed to read every family)

### 1.1 Per-process object table (`idt`), `proc+0xc48`

Reverse-engineered from `805a2020` (alloc), `805a2520` (set/create),
`805a2540` (set/open), `805a2560` (flag), `805a2570` (free), `805a25f0`
(unlock), `805a2620` (get by handle), `805a29e0` (remove by handle).

```
handle  = ((entry->gen & 7) << 13) | slot          (16-bit; 3-bit generation)
idt     = proc+0xc48
block   = idt->blocks[slot >> 7]                   (128 entries/block)
entry   = block + (slot & 0x7f) * 0x30
entry+0x00 : struct sx/mtx *  (per-id serialisation lock, allocated with the block)
entry+0x08 : char *name
entry+0x10 : void *object
entry+0x18 : owner thread (lock word)
entry+0x20 : u16 type
entry+0x22 : u16 flags   (0 = handle came from create, 1 = from open)
entry+0x26 : u16 state   (3 = live, 1 = being freed)
entry+0x28 : u32 generation (low 3 bits used in the handle)
```

`805a2620` verifies `state==3` and `type == requested` before returning the object,
and returns with the entry lock held; `805a29e0` additionally unlinks and returns the
object with the lock held. Callers must call `805a25f0`. Both compare the type as a
16-bit word (`movzx eax, WORD PTR [entry+0x20]`), so a type value > 0xffff would be
truncated — no in-scope caller does that (`0x110`, `0x120`, `0x1000|subtype`, `0x2000`).

Generation is only 3 bits, so after 8 reuses of a slot a stale handle aliases a new
live object of the **same type**. That is a real handle-reuse quirk (matches the 14.10
`831a` probe) but it cannot cross families: the 16-bit type compare rejects it.
This is why namedobj's user-controlled type is interesting but not cross-family
confusable (subtype `S` always yields type `0x1000|S`, never `0x110`/`0x120`/`0x2000`).

### 1.2 Global name registry (`0x83de5a78` rwlock)

* `80ba2af0(name, obj, type)` — insert; takes+releases the rwlock internally; allocates
  a 0x28 node `{next, prev, obj, name, type}`; returns nonzero on duplicate.
* `80ba3000(name, type, &out)` — lookup. **On a hit it returns `out = obj` with the
  rwlock still held** (`jmp` at `0x80ba30b1` skips the unlock block at `0x80ba30b3`);
  on a miss it unlocks and returns 0. Callers therefore do `refcount++` and then
  `80ba2ac0()` (unlock) while holding it.
* `80ba2c90(name, obj, type)` — remove; on a hit it unlinks and frees the node and
  **returns with the lock held**; the caller decrements/frees and calls `80ba2ac0()`.

This lock is what serialises `delete` against `open` for evf/osem (§3.1).

---

## 2. Per-family table

| Family (syscalls) | Object / alloc | Lookup, handle | Refcount discipline | Free path | Suspicious points |
|---|---|---|---|---|---|
| **evf** 0x21a–0x222 | 0x58 `malloc(0x58, M_WAITOK|M_ZERO)`; +0x00 event bits, +0x08 `struct mtx` (lock word +0x20), +0x28 `struct cv`, +0x38/+0x40 TAILQ head, +0x48 u32 flags (0x100 named, 0x1000 dead), +0x4c u32 waiters, +0x50 u32 refcount, +0x54 u32 pid | handle by `805a2620(idt,h,0x110)`; name by `80ba3000(n,0x110)` | named: create sets **1** + name-node; each `open` +1 under name lock. unnamed: 0 and unopenable | delete only if entry flag==0 (create); remove name under lock, `refcount--`, free at 0 after `80dd7e70` drains waiters. close only if flag==1; remove entry, `refcount--`, drain+free at 0 | 3-bit generation alias (same family); `evf_clear` does not test the 0x1000 dead bit; no underflow reachable (named starts at 1, decrement guarded by the named flag) |
| **osem** 0x225–0x22c | 0x60; +0x18 mtx lock word, +0x20 cv, +0x30/+0x38 TAILQ, +0x40 u32 count, +0x44 u32 attr (0x1000 dead), +0x48 u32 initial, +0x4c u32 max, +0x50 u32 waiters, +0x54 u32 refcount, +0x58 u32 pid | same, type `0x120` | same as evf | same as evf (`80e3e6e0` drains; free at 0) | `osem_cancel` resets `count` to the user value and wakes all with status 0x55 (logic, not memory safety); `osem_trywait` ignores the dead bit |
| **namedobj** 0x22d/0x22e | record `0x18` {name, opaque, **uninit qword**}; name `0x20`; both `malloc(...,0x8002)` | handle only, type `(u16)subtype | 0x1000` | **none** (no open) | delete: `805a29e0` matches type, then `fd_free`, `free(rec->name)`, `free(rec)` | user-controlled type; subtype 0x4000 accepted (→0x5000); 0x18-byte record with `+0x10` uninitialised; no consumer on 14.00 |
| **budget** 0x238–0x23b, 0x261, 0x262, 0x28a | 0x48; +0x00 name, +0x08 entry array, +0x10 mtx (+0x28 word), +0x30 u32 type, +0x34 u32 count, +0x38 u32 refcount, +0x3c u32 id, +0x40 u32 deleted | `805a2620(idt,h,0x2000)`; id table `0x838c4bd8` | create 0x38=0; `budget_set` 0x38++ | delete marks 0x40=1, frees only if 0x38<1 | **cred-gated** (`cred+0x60>>62`); global per-type table at `0x838c44e8` (5 × 0x168); the "invalid bid −6..−2" path only reads that table (BSS/zeros at runtime); 807af990 validates slot<15 before 807afb10 indexes it |
| **blockpool** 0x28d–0x28f, 0x291, 0x2a1 | 0x410b0 `malloc`; +0x00/+0x08 global list, +0x10 mtx, +0x30 vm handle, +0x38 region, +0x40 base, +0x58 refcount, +0x64 ptype | **no handle**: `vm_map_lookup_entry(proc->vmspace, addr)`; requires `vm_object+0x9d == 0x0b` and `!(entry->eflags & 2)` | fd holds 1 at +0x58 (close: `lock xadd -1`, free at old==1) | `80bb5da0`: unlink global list, `--count[ptype]`, free | indices from user addr/len; validated against the **entry**, not the object page array (`vm_object+0x160` u32[], `+0x190` bitmap); `entry->offset` not used in index math |
| **jitshm** 0x215/0x216 | segment `0x58` {next,prev,start,end,refcount@0x20,pid@0x44,pagearray@0x48,charged@0x50}; handle `0x18` {vmobj, segment, perms@0x14} | fd type 0xe; `fget` | seg+0x20 (1 per handle); deref `80910990` unlinks global alloc list and frees at 0 | unlink + `free(pagearray)` + `free(seg)` | cred-gated (`cred+0x68` bits 62/61), measured EPERM; lifetime is careful (failure path calls the same deref that unlinks) |
| **physhm** 0x275/0x276 | path copied into `malloc(0x400)`; sentinel `1` bypasses path | path/sentinel → `80b2a790` / `80b2b230` | n/a | fd close | sentinel skips sandbox prefix check; path prefix `"/SceWebCore/"` is a `memcmp`, so `../` traversal is possible in `open`; no `/` check in `unlink` |
| **thr** 0x278/0x27a/0x27b, 0x268, 0x1d0 | thread/proc structs | `80dbacf0(tid, pid)` pid-filtered | n/a | n/a | `thr_set_ucontext` is a stub (`return 0x4e`); `thr_get_ucontext` copies 0x4c0 from `rbp-0x530` (0x40 zero pad + 0x480 of a 0x440-filled context) — sizes fit, no leak |
| **dmem_container** 0x24a | — | — | — | — | `cap_check(0x2ad)`; index <5; `proc+0x5c4 = idx` selects the physical container later used by blockpool/mmap_dmem |
| **mmap_dmem** 0x274 | — | fd or phys range | — | — | multiple cred checks (`808114f0`, `80811530`, `80811260`), rejects "nonsecure WebCore"; flags/len validated |
| **rdup** 0x25b | — | target `pid` + fd index | file `f_count+0x28` | `fdrop` on install failure | only `cap_check(0x2ab)`; cannot target self (`pid == curproc->pid → EINVAL`); bound `idx < fdt->nfiles` looks sound |
| **free_stack** 0x26c | — | `vm_map_lookup_entry(proc->vmspace, (tf_rsp-0x80)&~0x3fff)` | — | `vm_object_page_remove(obj, entry->offset>>14, npages, 5)` | **no submap test, no object-type test, no cred check**; `tf_rsp` is user-controlled |

---

## 3. Ranked candidates

### 3.1 (Rank 1) `free_stack` — unchecked `vm_map_entry.object` union reached with a user-controlled address

**Handler:** `0xffffffff80ce2980` (`sys26c`, narg 0). Source module `a53mm_trace.c`
(per `dump/kdisasm/_index.csv`).

Decompiled (`dump/ghidra_out/syscalls/sys26c_free_stack.c`):

```c
uVar1 = *(undefined8 *)(*(long *)(param_1 + 8) + 0x200);        /* proc->vmspace      */
uVar5 = *(long *)(*(long *)(param_1 + 0x460) + 0x100) - 0x80U
        & 0xffffffffffffc000;                                  /* (tf_rsp-0x80) & ~0x3fff */
FUN_ffffffff804ce5a0(uVar1,0,0);                                /* vm_map lock        */
iVar3 = FUN_ffffffff804ce9b0(uVar1,uVar5,&local_30);            /* vm_map_lookup_entry */
if (iVar3 != 0) {
  uVar4 = (uint)(uVar5 - *(long *)(local_30 + 0x20) >> 0xe);    /* (addr-entry->start)>>14 */
  if (0 < (int)uVar4) {
    FUN_ffffffff8066bfe0(*(undefined8 *)(local_30 + 0x50),     /* entry->object       */
                         *(long *)(local_30 + 0x58) >> 0xe,    /* entry->offset>>14   */
                         uVar4 & 0x7fffffff, 5);
  }
}
FUN_ffffffff804ce5f0(uVar1,0,0);
```

Asm confirms the argument order and that the object is used unchecked:

```
ffffffff80ce29de: mov  rax,[rbp-0x28]        ; entry
ffffffff80ce29e2: sub  r14,[rax+0x20]        ; addr - entry->start
ffffffff80ce29e6: shr  r14,0xe
ffffffff80ce29ea: test r14d,r14d
ffffffff80ce29ed: jle  ...                   ; npages == 0 -> no call
ffffffff80ce29ef: mov  rsi,[rax+0x58]        ; entry->offset
ffffffff80ce29f3: mov  rdi,[rax+0x50]        ; entry->object (union with sub_map)
ffffffff80ce29f7: and  r14d,0x7fffffff
ffffffff80ce29fe: mov  ecx,0x5              ; OBJPC_SYNC|OBJPC_NOSYNC
ffffffff80ce2a03: mov  rdx,r14               ; "end" = npages
ffffffff80ce2a06: sar  rsi,0xe
ffffffff80ce2a0a: call 0xffffffff8066bfe0   ; vm_object_page_remove()
```

`FUN_ffffffff8066bfe0` is `vm_object_page_remove()` (`vm_object.c`; it locks
`object+0x18`, bails on `start >= end`, walks the object's radix tree and frees
pages). Its only guard is `if (object == NULL) return`.

**Why the address is user-controlled.**
`td+0x460` is `td_frame`. The syscall-entry path writes the trapframe base there:

```
ffffffff8045fbab: mov QWORD PTR [rdi+0x460],rsp     ; rdi = gs:0 (curthread)
```

and the same entry code tests `tf_rflags` at `frame+0xf8`
(`mov esi,[rsp+0xf8]; and esi,0x100`). With rflags at `+0xf8`, the hardware-saved
`tf_rsp` is at `+0x100`, which is exactly the field `free_stack` reads. On a
`syscall` instruction `tf_rsp` is the user's `rsp` at that instruction. Therefore
any 16-KiB-aligned address `A` can be selected by `rsp = A + 0x80 + k*0x4000`.

**Why this is not just a logic bug.** `blockpool_map` uses the same
`vm_map_entry` and performs the two checks that `free_stack` omits
(`sys28e_blockpool_map.c:46-48`):

```c
if ((((iVar9 != 0) && ((*(byte *)(local_40 + 0x60) & 2) == 0)) &&   /* !MAP_ENTRY_IS_SUB_MAP */
     (lVar5 = *(long *)(local_40 + 0x50), lVar5 != 0)) &&
    ((*(char *)(lVar5 + 0x9d) == '\v' && ...)))                     /* OBJT_* type gate      */
```

`entry+0x60 bit 0x2` is `MAP_ENTRY_IS_SUB_MAP`; for a submap entry
`entry->object` is really a `vm_map_t`, not a `vm_object_t`
(`struct vm_map_entry { ... union { vm_object_t object; vm_map_t sub_map; } ... }`).
`free_stack` neither rejects submaps nor checks `object+0x9d`. Passing a
`vm_map_t` to `vm_object_page_remove()` walks/locks/frees the wrong type:
type confusion in kernel memory. On a normal anon/vnode/device mapping it calls
`vm_object_page_remove()` on an object the caller does not own (page-cache
invalidation; with `OBJPC_NOSYNC` dirty pages are dropped without writeback).

**Trigger sketch.**

```asm
; in userland, mapping M is any existing mapping (own file map, blockpool map, ...)
mov  r12, rsp                       ; save real stack
lea  rsp, [TARGET + 0x80]           ; TARGET 16K-aligned, inside M, > M.start
mov  rax, 0x26c
syscall                             ; free_stack()
mov  rsp, r12
; if M is a blockpool/physhm mapping: pages now removed from the vm_object while
; the blockpool allocator still owns them -> later unmap/destroy frees them again
```

There is no credential, capability, fd, or handle test anywhere in the handler;
it takes no arguments at all.

**Caveats / what still needs proof.**
1. User `vm_map`s normally contain no `MAP_ENTRY_IS_SUB_MAP` entries; the type
   confusion needs a submap in the process map (not demonstrated statically).
2. The page-removal consequence on anon/vnode objects is proven; the stronger
   "double free of physical pages via blockpool" needs the blockpool mapping to
   exist and to still own those pages.
3. `vm_object_page_remove` may call `pmap_remove_all` per page, which would make
   the shared-mapping case a DoS/page-invalidation rather than a UAF.

Confidence: **medium-high** that the missing guards are a real defect and that the
address is attacker-controlled; **medium** that it yields kernel memory corruption
rather than page-cache corruption without the blockpool/physhm combination.

---

### 3.2 (Rank 2) `blockpool_map` / `unmap` / `batch` / `move` — page index from user VA, bounds-checked against the entry only

**Handlers:** `0xffffffff80bb7700` (map), `0xffffffff80bb7fa0` (unmap),
`0xffffffff80bb80d0` (batch), `0xffffffff80bb9400` (move).

All four do the same thing: convert the user-supplied address/length into
16-KiB page indices and pass them to the blockpool core
(`FUN_80bb7930` map, `FUN_80bb6400` unmap, `FUN_80bb9580` move).

`sys28e_blockpool_map.c:22-60`:

```c
lVar3 = *(long *)(*(long *)(param_1 + 8) + 0x200);          /* vmspace       */
if (((*(ulong *)(lVar3 + 0x20) <= uVar2) && ((short)uVar2 == 0)) &&
    (uVar2 < *(ulong *)(lVar3 + 0x28))) {                   /* vmspace range */
  uVar4 = param_2[1];
  if (((uVar4 & 0xffff) == 0) && (uVar4 <= *(ulong *)(lVar3 + 0x28) - uVar2)) {
    ...
    iVar9 = FUN_ffffffff804ce9b0(lVar3,uVar2,&local_40);    /* entry         */
    ...
    if (... (lVar5 = *(long *)(local_40 + 0x50), lVar5 != 0) &&
        ((*(char *)(lVar5 + 0x9d) == '\v' && (uVar4 <= *(long *)(local_40 + 0x28) - uVar2)))) {
      ...
      iVar9 = (int)(uVar2 - lVar6 >> 0x10);                 /* lVar6 = entry->start */
      uVar10 = FUN_ffffffff80bb7930(lVar3,lVar5,lVar6,iVar9,
                                    (int)(uVar4 >> 0x10) + iVar9,uVar1,uVar11);
```

`FUN_80bb7930` then treats `vm_object+0x160` as a u32 array indexed by those page
numbers (`0x80bb7a46`):

```
lea  rcx,[r14+rcx*4]        ; r14 = [object+0x160], rcx = start page
loop: cmp DWORD PTR [rcx+rdx*4],0    ; reads [start .. end)
...
movzx edx,BYTE PTR [r8+r9]           ; r8 = [object+0x190], r9 = start>>5
```

The only checks are (a) the address/length lie inside the `vm_map_entry` and
(b) `object+0x9d == 0x0b`. There is **no check against the size of the array at
`object+0x160`**, and the index is `(addr - entry->start) >> 16` — `entry->offset`
is passed separately but is not added to the index. So:
* if the same `vm_object` is mapped by an entry with `entry->offset != 0`, the
  computed index addresses the wrong object pages (aliasing / wrong physical
  pages, allocator accounting mismatch);
* if a `vm_map_entry` can outlive or exceed the blockpool's page array (re-map,
  split/merge via `mprotect`, or a mapping made by another path), the index walks
  out of the `+0x160` / `+0x190` arrays.

`blockpool_unmap` repeats the same pattern (`sys28f_blockpool_unmap.c:20-39`)
with `iVar6 = (int)(uVar1 - *(long *)(local_40 + 0x20) >> 0x10)`.

`blockpool_batch` (0x291) additionally has a fully user-controlled iteration
count and a user-pointer chain: `lVar10 = (long)iVar1 * 0x20 + lVar2`, each
element copyin'd from `lVar11`, handlers may rewrite `local_40`. The element
address/length are validated per element against the same entry
(`80bb83f0`, `80bb8a20`, `80bb9330`), so this is not a direct kernel write, but
it is a second way to drive the same page-index logic with attacker-chosen
addresses.

No credential check exists in any of these four handlers.

Confidence: **medium** that the missing object-size / `entry->offset` handling is
exploitable; the type gate (`+0x9d == 0x0b`) prevents reusing jitshm/anon objects.

---

### 3.3 (Rank 3) `namedobj_create` / `namedobj_delete` — user-controlled type, 0x18-byte record

**Handlers:** `0xffffffff80cec8b0` / `0xffffffff80ceca30`. Create is **confirmed
reachable on 14.00** (returned handle `0x9f`, `research/ws1_sony_syscalls.md` §1.1).

```c
uVar8 = *(uint *)(param_2 + 2);                     /* args[2] subtype          */
uVar6 = malloc(0x20); copyinstr(args[0], uVar6, 0x20);
puVar7 = malloc(0x18, /*M_WAITOK|?*/ 0x8002);
*puVar7 = uVar6;
puVar7[1] = param_2[1];                             /* opaque, not dereferenced */
uVar8 = uVar8 & 0xffff | 0x1000;                    /* type = 0x1000|subtype    */
FUN_ffffffff805a2520(local_40,uVar8,puVar7,uVar6);  /* id_set(type, rec, name)  */
retval = handle;
```

Delete matches on the same 16-bit type and frees `rec->name` and `rec`
(`sys22e_namedobj_delete.c`). Record layout is only `0x18` bytes
(`{name, opaque, uninitialised qword}`); `+0x10` is never written.

The PS4 4.05 bug was: create with subtype `0x4000` → type `0x5000`; the
`mdbg_service` consumer (`namedobj_create_ex`) then cast the 0x18-byte record to a
0x28/0x40-byte debug object and wrote past it, corrupting `rec->name`; delete then
`free()`d the corrupted pointer. The *precondition* (user-controlled type,
`0x1000|subtype`, subtype `0x4000` accepted) is present in the 14.00 handler — the
decompiled check only rejects nothing; there is no `subtype & 0x4000` test.

On 14.00 the consumer is not reachable (`mdbg_service` 0x259 is gated/lethal,
`regmgr_call` EPERM). So this is a live type-field/record-size mismatch with no
reachable cast. Worth keeping on the list because it is the only confirmed-reachable
family in scope and the field is genuinely attacker-controlled.

Confidence: **medium** for the type field surviving; **low** for exploitability.

---

### 3.4 (Rank 4) `rdup` — cross-process fd duplication behind one capability

**Handler:** `0xffffffff8093aff0`.

```c
uVar9 = FUN_ffffffff80d052d0(param_1,0x2ab);        /* cap_check(cred, 0x2ab)   */
if ((int)uVar9 != 0) return;
iVar3 = param_2[2];                                  /* target fd                */
if (iVar3 < 0) return EINVAL;
if (*param_2 == curproc->pid) return EINVAL;         /* cannot target self       */
lVar10 = FUN_ffffffff807449d0();                     /* pfind(*param_2) [asm]    */
puVar4 = *(u8 **)(lVar10 + 0x48);                    /* filedesc                 */
...
FUN_ffffffff80e75020(puVar1);                        /* sx_xlock(fd->sx)         */
piVar5 = (int *)*puVar4;
if (iVar3 < *piVar5) {                               /* idx < fdt_nfiles         */
  lVar10 = *(long *)(piVar5 + (long)iVar3 * 0xc + 2);
  if (lVar10 != 0) { atomic_inc(lVar10 + 0x28); ... install into caller ... }
}
```

The bound check and the `lVar10 != NULL` test look sound; there is no off-by-one
(`idx < nfiles`). The issue is policy: a process holding capability 0x2ab can
duplicate **any** fd of **any** other pid (files, sockets, `/dev`), i.e. read/write
another process's I/O. Whether WebContent holds 0x2ab is unknown (unprobed).
Not memory corruption by itself.

---

### 3.5 (Rank 5) `dmem_container` — container switch feeding the physical allocator

**Handler:** `0xffffffff805d6a20`.

```c
if ((ulong)*param_2 != 0xffffffff) {
  uVar3 = FUN_ffffffff80d052d0(param_1,0x2ad);       /* cap_check(0x2ad)         */
  if (((int)uVar3 == 0) && (uVar3 = 0x16, *param_2 < 5) &&
      ((&DAT_ffffffff83710e88)[(ulong)*param_2 * 0x27] != 0)) {
    *(uint *)(proc + 0x5c4) = *param_2;              /* set DMEM container       */
    uVar3 = 0;
  }
}
```

Asm shows the real form: `idx <= 4`, stride `0x138`, test
`[table + idx*0x138 + 0x38] != 0`. `proc+0x5c4` is then read by
`blockpool_open` (`FUN_805cc230(container,0)`) and `mmap_dmem`
(`FUN_805d3e70(..., container, ...)`) to select the physical/DMEM region. A
process that can pass `cap_check(0x2ad)` can point its blockpool/DMEM mappings at
another container. Gated; unprobed.

---

## 4. Families checked and found sound (negative results, with the reason)

### 4.1 evf/osem lifetime — no UAF

The pattern that matters is `delete`/`close` vs a blocked `wait`:

* `evf_wait` (`0x80dd8470` → `0x80dd7500`) looks up the object with
  `805a2620(idt,h,0x110)` (entry lock held), then blocks on the object's own
  mutex/cv (`obj+0x08` mtx base / lock word `obj+0x20`, cv `obj+0x28`).
* `evf_delete` (`0x80dd8310`) first calls `805a2620` on the **same entry**, so it
  cannot run while the waiter holds the entry lock; then `80dd7e70(obj)`:
  `mtx_lock(obj+0x20)`, set `flags |= 0x1000`, unlink every waiter from the
  TAILQ at `obj+0x38`, `cv_broadcast`, then `while (obj+0x4c) cv_wait(cv, mtx)`
  and only then unlock.
* each woken waiter decrements `obj+0x4c` under the same mtx
  (`0x80dd78f7-0x790e`), so `80dd7e70` returns only after the last waiter has
  stopped touching the object; the waiter's final object access is before its
  `mtx_unlock`.
* `evf_close` (`0x80dd8a80`) only acts on entries whose flag==1 (opened), removes
  the id entry, then `80ba2aa0()` (name lock), `refcount--`, and if 0 drains via
  `80dd7e70` and frees. `evf_delete` only acts on flag==0 (creator).
* named objects start at refcount 1 and are in the name registry; an `open` can
  only increment while holding the registry lock, and `delete` removes the name
  under that lock *before* decrementing, so an `open` cannot resurrect an object
  that is being freed. Unnamed objects (refcount 0) are not in the registry and
  cannot be opened, so their unconditional free in delete is safe.

`osem` is the same with `+0x54` refcount, `+0x40` count, `+0x4c` max and
`80e3e6e0` as the drain. `osem_post` clamps `count+n` against `max` with a signed
overflow test (`80e3e3eb: add; js`), and `osem_trywait` only subtracts when
`count >= n`. `osem_cancel`'s count reset is an ABI oddity, not a memory-safety
issue.

The only evf/osem weakness is the 3-bit generation alias in the shared id table
(§1.1), which is same-family only.

### 4.2 `jitshm_create/alias`

Credential-gated: `FUN_81550/815b0` test `cred+0x68` bits 62/61; the handler only
proceeds if one is set. Measured `EPERM` on hardware. Refcounting is careful:
segment `+0x20` refcount, `80910990` decrements and, at zero, unlinks from the
global alloc list, undoes `_DAT_83b603a0`, frees the page array and the segment.
The fd-alloc failure path in create calls that same deref, so the global list is
not left dangling.

### 4.3 `physhm_open/unlink`

`open` copies the path into a 0x400 buffer with `copyinstr` and requires
`*path == '/'`; the sandbox test is a 12-byte prefix compare to `"/SceWebCore/"`.
The anonymous sentinel (`arg0 == 1`) skips the path/sandbox branch entirely. The
resulting fd has no pager on 14.10 (first fault kills the process). No memory
primitive found in the handler. (`unlink` omits the `'/'` test and uses the same
prefix compare, so `..` traversal in the path is possible — a filesystem policy
bug, not memory corruption.)

### 4.4 `thr_*`

* `thr_set_ucontext` 0x27b is `return 0x4e` (dead).
* `thr_get_ucontext` 0x27a: frame buffer `memset(rbp-0x530,0,0x500)` exactly
  reaches the canary at `rbp-0x30`; the ucontext is written at `rbp-0x4f0`
  (0x4c0 bytes) ending at `rbp-0x31`; the copyout is 0x4c0 from `rbp-0x530`,
  i.e. 0x40 zero bytes + 0x480 of the 0x440-byte context (the trailing 0x40 is
  still inside the zeroed region). No overflow, no uninitialised leak.
* `thr_suspend_ucontext` 0x278 and `thr_get_ucontext` re-lookup the thread by
  `(tid, curproc->pid)` [asm `0x80641842/0x80641998`] and compare the pointer
  after the sleep; no cross-process access.

### 4.5 `budget_*`

Every entry point starts with `FUN_ffffffff80810f20(cred)` =
`(cred[0x60] >> 62) & 1`; `budget_create` additionally requires
`cred[0x58] == 0x4800000000000010` (`thunk_808110e0`). Not reachable from a
sandboxed game without a cred bug. Internally the risky-looking index in
`807afb10` (global table at `0x838c44d0 + type*0x168`, slot index `arr[i][0]`)
is fed only by `807af990`, which rejects `type >= 15` (`lea eax,[r15-0xf];
cmp eax,0xfffffff1; jbe`) and copies the validated type into the array first.
`budget_get`'s global path (`bid -6..-2`) reads only the 5 × 0x168 BSS table and
is bounded by `min(user_count, 14)`; the stack buffer is exactly 14 × 0x18.

### 4.6 `blockpool_open` / close

`blockpool_open` takes no credential; it allocates 0x410b0, inserts into a global
list and indexes the per-`ptype` accounting arrays
(`0x83de5e90` / `0x83de5ec0`) with `proc+0x5d0`. The only bound is
`if (-1 < (int)uVar2)` — a missing upper bound — but `proc+0x5d0` is the
round-robin ptype assigned in `sce_cpurv.c` (`(counter % 5)`, plus writes of
0/1/2 elsewhere) and `budget_set` clamps it to 0..3, so the index is 0..4 in
practice. Close (`0x80bbac40`) does `lock xadd [obj+0x58],-1` and frees at old==1;
the fd owns the only reference.

---

## 5. Reachability notes

| Syscall | libkernel_web stub | cred/cap gate in handler | sandbox filter |
|---|---|---|---|
| `free_stack` 0x26c | yes (`0x1b5b0`) | **none** | unprobed |
| `blockpool_*` 0x28d/28e/28f/291/2a1 | yes | **none** | unprobed |
| `namedobj_*` 0x22d/22e | yes | **none** | passes (confirmed) |
| `evf_*` 0x21a–222 | yes | **none** | unprobed |
| `osem_*` 0x225–22c | yes | **none** | unprobed |
| `thr_*` 0x268/1d0/278/27a/27b | yes | none (same-process pid filter) | unprobed |
| `rdup` 0x25b | yes (`0x1d0d0`) | `cap_check(0x2ab)` | unprobed |
| `dmem_container` 0x24a | yes (`0x1bd90`) | `cap_check(0x2ad)` | unprobed |
| `mmap_dmem` 0x274 | yes | cred checks (`808114f0`, `80811530`, `80811260`) | unprobed |
| `jitshm_*` 0x215/216 | yes | cred bits 62/61 | **EPERM** (measured) |
| `budget_*` 0x238–23b/261/262/28a | **no stub** (raw syscall only) | cred bit 62 + magic `cr_flags` | n/a |
| `physhm_*` 0x275/276 | yes | sentinel bypasses path check | pending |

Given the premise that a userland UAF/ROP chain already yields arbitrary syscall
execution, the sandbox filter is not the limiting factor for ranks 1–3; the
credential/capability checks are. That is why `budget_*` and `jitshm_*` are
demoted despite having interesting code, and why `free_stack` and `blockpool_*`
are at the top.

---

## 6. Open questions / next static steps

1. **`free_stack`**: enumerate whether the 14.00 user `vm_map` can contain
   `MAP_ENTRY_IS_SUB_MAP` entries (kernel `vm_map` is separate on amd64, but
   Sony's a53mm may insert managed-range submaps). If yes, rank 1 becomes a
   direct kernel type confusion, not a page-cache issue.
2. **`vm_object_page_remove` on `OBJT_*` Sony types**: check `object+0x9d`
   values used by blockpool/physhm and whether `vm_page_free`/`pmap_remove_all`
   is used for them (determines UAF vs DoS).
3. **blockpool**: determine the size of the array at `vm_object+0x160` and
   whether a `vm_map_entry` for a blockpool object can be made larger than it
   (mmap length/offset validation in the bpool `d_mmap` path).
4. **`8093aff0` (`rdup`)**: confirm whether `fdt` at `[filedesc]` really has
   `u32 nfiles` at +0 and whether the 0x30-byte entry layout matches the
   install path (`809378d0`); if the bound field is not `nfiles`, the read
   `[fdt + 8 + fd*0x30]` is out of bounds and `atomic_inc(file+0x28)` is an
   arbitrary increment.

---

## 7. Files / addresses used

| Item | Value |
|---|---|
| text slice | `dump/kernel_1400/kernel_1400.elf`, offset `VA-0xffffffff80210000+0x10000` |
| id table ops | `805a2020`, `805a2520`, `805a2540`, `805a2560`, `805a2570`, `805a25f0`, `805a2620`, `805a29e0` |
| name registry | `80ba2aa0`/`80ba2ac0`, `80ba2af0`, `80ba3000`, `80ba2c90` |
| evf inner | `80dd7500` (wait), `80dd7b00` (set), `80dd7d30` (cancel), `80dd7e70` (drain) |
| osem inner | `80e3deb0` (init), `80e3df10` (wait), `80e3e3b0` (post), `80e3e530` (cancel), `80e3e6e0` (drain) |
| blockpool inner | `80bb6220` (range reserve), `80bb6400` (unmap core), `80bb7930` (map core), `80bb9580` (move core), `80bb5da0` (free) |
| free_stack | `80ce2980`; callees `804ce9b0` (vm_map_lookup_entry), `8066bfe0` (vm_object_page_remove) |
| trapframe proof | `8045fbab` stores `rsp` at `td+0x460`; `8045fbb2` tests `tf_rflags` at `frame+0xf8` ⇒ `tf_rsp` at `frame+0x100` |
