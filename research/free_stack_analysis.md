# `free_stack` (syscall 0x26c) — 14.00 static analysis

> **CORRECTION 2026-11-30 (supersedes §1.2, §2 and verdict item 2 below).**
> The object gate was read with the wrong enum numbering. In this kernel the
> FreeBSD object types are `0 OBJT_DEFAULT`, `1 OBJT_SWAP`, `2 OBJT_VNODE`,
> `3 OBJT_DEVICE`, `4 OBJT_PHYS`, `5 OBJT_MGTDEVICE`, `6 OBJT_SG`, … . The
> `_vm_object_allocate` switch at `0x80669ff0` proves it: the jump table
> (`0xffffffff817c9dc0`) maps types **0 and 1 to `flags = 0x2000`**
> (`OBJ_ONEMAPPING`), type **2 to `flags = 0`**, types 3/6 to
> `OBJ_FICTITIOUS|OBJ_UNMANAGED`, type 4 to `OBJ_UNMANAGED`.
>
> Therefore the gate at `0x8066c08c` —
> `cmp byte [obj+0x9d],1; ja skip; test byte [obj+0xa1],0x20; je skip` — means
> **type ≤ OBJT_SWAP AND OBJ_ONEMAPPING**: `free_stack` processes
> **anonymous/default and swap objects that are mapped exactly once**, and
> **skips vnode objects (type 2)**. It is the vnode case that is a no-op, not
> the anon case.
>
> Consequences:
> * `probe75` (anonymous stack) did exercise the bug and panicked the console;
>   `probe80` (vnode font) was a no-op and its crash was the thread/stack
>   layout, not `free_stack`.
> * The real primitive is a **writable dangling PTE to a freed anonymous
>   page**. `vm_page_free_toq` in this image does **not** call
>   `pmap_remove_all`/`pmap_advise` (no call to `0x80af7f70` anywhere in
>   `0x80db4xxx..0x80db4fxx`), and the `KASSERT(!pmap_page_is_mapped)` string
>   "freeing mapped page" is **absent** from both kernel images (compiled out).
>   So the page is returned to the free list while the caller's PTE and pmap
>   pv-entry survive.
> * PS5 14.00 uses **16 KiB VM pages**: `mmap`, `mprotect`, `madvise` and
>   `mincore` all mask with `0x3fff` and shift by 14 (`0x80cde460` etc.), and
>   `free_stack` uses the same `>>14` (`0x80ce29e6`). `npages` is in 16 KiB
>   units.
> * `vm_object_page_remove` returns immediately for `obj == NULL`
>   (`0x8066bfe0 test rdi,rdi`), so a not-yet-materialised anon entry is safe.
>
> The exploitation shape would be page-table takeover: free a resident anon
> page, force a fresh PTE-page allocation to reuse it, then read/write the page
> tables through the stale, still-writable user PTE. **probe132 (hardware)
> showed the page is not reused by the next anon fault** (`out0/out2` keep
> their patterns, `outn` shows the marker). The reason is allocator
> discipline, not a failed gate:
> * `vm_phys_free_pages` inserts at the **tail** (`vm_freelist_add(fl, m,
>   order, 1)`) while allocation takes `TAILQ_FIRST` — the free list is FIFO,
>   so a freshly freed page sits behind every page already free;
> * anon data uses `VM_FREEPOOL_DEFAULT`, page tables/kernel slabs use
>   `VM_FREEPOOL_DIRECT`, and the freed anon pages stay in DEFAULT.
> So the bug is a strong *DoS* (old probe75) and a live anon-page UAF, but
> immediate reclaim is not available on a memory-rich console.
> **probe133 (hardware, 2026-11-30):** `mprotect(PROT_NONE)` → `pmap_remove` →
> synchronous `invlpg`, then `mprotect(RW)` and a read; the refault returned the
> same physical page (`post0 == pre0 == P0`). So in the probe132/133 shape the
> gate did **not** fire at all, and the allocator blocks reclaim even if it
> does. **Verdict: closed as a DoS / non-weaponizable anon-page UAF.** Do not
> spend more boots on this lane. See `research/hardware_results.md` 2026-11-30.

Handler `0xffffffff80ce2980`, sysent row 620 (`dump/sysent_1400.csv`), `narg=0`.
User stub: `libkernel_web.sprx` RVA `0x1b5b0`
(`48 c7 c0 6c 02 00 00 | 49 89 ca | 0f 05 | 72 01 | c3` = `mov rax,0x26c; mov r10,rcx; syscall; jb err; ret`).

All addresses below were re-derived from `dump/kernel_1400/kernel_1400.elf`
(text file offset = VA - `0xffffffff80210000` + `0x10000`) and, for callees,
Ghidra decompilation of the same image. Nothing here was taken on trust from the
earlier `audit_sony_objects.md`; two of its conclusions are corrected.

---

## 1. Control flow (verified)

```c
undefined8 free_stack(thread *td)                       // 0xffffffff80ce2980
{
    vmspace *vm  = td->td_proc->p_vmspace;              // [td+8]+0x200
    uint64   A   = ((*(uint64 *)(td->td_frame + 0x100)) - 0x80) & ~0x3fff;
                                                        // td_frame at td+0x460
    vm_map_lock(vm, 0, 0);                              // 0xffffffff804ce5a0
    if (vm_map_lookup_entry(vm, A, &entry)) {            // 0xffffffff804ce9b0
        uint32 npages = (uint32)((A - entry->start) >> 14);   // entry+0x20
        if ((int)npages > 0)
            vm_object_page_remove(entry->object,        // entry+0x50
                                  entry->offset >> 14,  // entry+0x58
                                  npages & 0x7fffffff,
                                  5);
    }
    vm_map_unlock(vm, 0, 0);                            // 0xffffffff804ce5f0
    return 0;                                           // always
}
```

Facts established from the disassembly:

* `td+0x460` is `td_frame`. The LSTAR stub at `0xffffffff8045f990` saves the
  user `rsp` to `gs:0x7a8`, builds the trapframe on the kernel stack, and does
  `mov [rsp+0x100], r11` where `r11 = gs:0x7a8` (`0x8045f9c1..0x8045f9cb`) —
  i.e. **`frame+0x100` is the user `rsp` at the `syscall` instruction**. The
  frame is `{rdi,rsi,rdx,r10,r8,r9}` at `+0x00..+0x28`, `rax` at `+0x30`,
  `rip +0xe8`, `cs +0xf0`, `rflags +0xf8`, `rsp +0x100`, `ss +0x108` (the
  `iretq` path does `add rsp,0xe8; iretq`). `td_frame = rsp` is stored at
  `0x8045fbab`, immediately before `call syscall()` (`0x805f7ff0`).
* `vm_map_lookup_entry` returns 1 and `*entry` = the entry with
  `start <= A < end`; on miss it returns 0 and `*entry` = the previous entry,
  so the caller correctly skips.
* The handler takes **no arguments** (all six arg registers are ignored), makes
  **no `priv_check`/`cap_check`/credential/fd/handle test**, performs **no
  `copyin`/`copyout`**, and **always returns 0**. There is no error path.
* `npages` is a 32-bit truncation of `(A - entry->start) >> 14` and is capped to
  `0x7fffffff`; negative/zero counts skip the call.

### 1.1 What `FUN_ffffffff8066bfe0` actually is (this changes the analysis)

It is the **object-side page handler that `vm_map_madvise` calls**, not vanilla
`vm_object_page_remove`. Its only two callers are:

* `FUN_ffffffff804d63f0` = `vm_map_madvise(map, start, end, behav)`, at
  `0x804d6593` and `0x804d6647`;
* `free_stack`.

`vm_map_madvise` for `behav ∈ {MADV_DONTNEED=4, MADV_FREE=5}` does, per entry:

```c
pmap_advise(map->pmap, sva, eva, behav);                  // 0xffffffff80af93b0
vm_object_page_remove(entry->object, off_pidx, end_pidx, behav);
```

`pmap_advise` (`0x80af93b0`) is *implemented only for advice 4 and 5* (its first
test is `if (advice != 4 && advice != 5) return;`) and is the half that walks
the page tables and invalidates/clears the PTEs. The object-side function then
frees the `vm_page`s. **The `5` the handler passes is `MADV_FREE`, not
`OBJPC_SYNC|OBJPC_NOSYNC`.** The object function was compiled with the
`MADV_WILLNEED` populate path inlined as well (`options==3` → `vm_page_alloc`
`VM_ALLOC_ZERO|VM_ALLOC_WIRED` at `0x80db2200`).

Therefore `free_stack` performs **only the object half of `madvise(MADV_FREE)`**
and omits `pmap_advise`. That is the actual defect.

### 1.2 The object-type gate

Inside the object helper, for `options == 5` every pindex is first tested:

```c
if (obj->type > OBJT_VNODE || (obj->flags_at_0xa0 & 0x2000) == 0)
        goto next_pindex;                     /* 0x8066c08c..0x8066c094 */
```

* `obj+0x9d` is the object type (`blockpool_map` tests the same byte for `0x0b`).
  `type <= OBJT_VNODE` means only `OBJT_DEAD`/`OBJT_VNODE` are considered.
* `obj+0xa1 & 0x20` is bit `0x2000` of the flag word at `obj+0xa0`; in the
  FreeBSD 12/13 layout that is `OBJ_MIGHTBEDIRTY`, i.e. a vnode object that has
  been mapped writable (or dirtied). (Residual uncertainty: the exact flag name
  in this tree is inferred from the bit value; the behavioural gate is not.)

Consequences:

* **anonymous/default objects (type 3) are skipped entirely**: the call is a
  complete no-op, not even a "stack trim";
* swap/phys/device objects and **submap entries** (`entry->object` is a
  `vm_map_t`, whose `+0x9d` byte is not a small object type) are also skipped.
  The earlier "rank-1 submap type confusion" claim is therefore **effectively
  dead** for this call site;
* a **vnode-backed entry that is flagged OBJ_MIGHTBEDIRTY** is processed: each
  present page with `wire_count == 0`, `hold_count == 0` is freed via
  `vm_page_free_toq` (`0x80db48f0`), **with no `pmap_remove_all`**.

The page-free path for `options==5` is `0x80db4ef0(page,5)` →
`vm_page_free_toq(page, ...)`; the `pmap_*` code (`0x80af7f70`, page-table/pv
walk) is only reached for `options==4`. That confirms the split: the 5 path
assumes the PTEs are already gone.

### 1.3 Pindex arithmetic bug

The end argument is `(A - entry->start) >> 14`, a *relative* page count, while
the start argument is `entry->offset >> 14`. For `entry->offset != 0` the range
is usually `start >= end` and the callee returns immediately. Only whole-file /
offset-0 mappings (and anon mappings, which are skipped anyway) produce a real
range. This is another reason a normal thread stack (offset 0) is not affected:
it is anon, so it is skipped.

---

## 2. Effect on a normal caller / args

* **Normal user stack (main thread or pthread/`thr_new` thread):** the stack is
  an anonymous `OBJT_DEFAULT` object. `type > OBJT_VNODE` → skipped. **No pages
  are freed, no PTEs change, return value 0.** A syscall issued with the normal
  `rsp` is harmless. (This also means the "self-DoS" framing of the first audit
  is wrong.)
* **No argument selects the address.** The only input is `tf_rsp`; any
  16-KiB-aligned `A` is selected with `rsp = A + 0x80 + k*0x4000`, and `A` must
  lie inside a mapped entry. Arguments rdi…r9 are ignored.
* **Writable vnode mapping:** pages in `[entry->offset>>14, (A-entry->start)>>14)`
  are removed from the vnode's `vm_object` and freed, while the calling
  process's PTEs (and the pmap pv-list entries) still reference them →
  **dangling user mapping / physical-page UAF**. The window is large: nothing
  invalidates the PTE until the mapping is unmapped/truncated or the stale page
  is reallocated and reused.
* For a `MAP_PRIVATE` file mapping the stale PTEs are read-only (COW), so the
  immediate primitive is a **read-only physical-page alias** (info leak / reuse
  detection); a `MAP_SHARED` writable file mapping would give read/write.
* It is a **user physical-page UAF, not directly kernel R/W**. Kernel R/W would
  require reclaiming the freed page as a page-table page or a kernel object and
  winning that race — a further research step.

---

## 3. Privilege gate and reachability

* **Gate: none** in the handler. The generic dispatcher only has a
  restricted-execution filter at `0x805f8235`: if `td+0x529 & 2` is set, only
  `thr_self (0x1b0)`, `mdbg_service (0x259)` and `thr_get_ucontext (0x27a)` are
  allowed. That is a debug/suspend mode, not normal execution; no per-syscall
  credential check exists for 0x26c.
* `0x26c` **is present** in `libkernel_web_stubs.js` (entry `620: 0x1b5b0`) and
  the stub bytes were verified in `dump/libkernel_web.sprx`.
* Independently, the harness wrapper `libkernel_base + lk_close + 7` lands on
  `mov r10,rcx; syscall` of the `close` stub, so **any** syscall number
  (including 0x26c) can be issued even if no exported stub existed.
* Nothing in `SANDBOX_MAP.md` / `PHASE1_REPORT.md` indicates a kernel-side
  syscall filter; sandbox verdicts there are per-syscall `EPERM`/`ENOSYS`
  results. 0x26c has never been probed.
* Note: `payload.probe72.js` (anonymous 64-KiB stack) will exercise the syscall
  but, per §1.2, **cannot** show an effect: anon objects are skipped. It is a
  guaranteed false negative. `payload.probe74.js` (file-backed font mapping,
  `MAP_PRIVATE|MAP_PREFAULT_READ`, stack 0x14000) is the right shape.

---

## 4. Safe hardware probe

Goal: observe the object-side removal on a mapping we own, with no risk to the
main thread and no dependence on the anon path.

Design (matches `probe74`, with the expected signals made explicit):

1. Main chain:
   * `open(<app>/common/font/SST-Roman.otf, O_RDONLY, 0)` → fd (read-only is
     enough; `MAP_PRIVATE` + `PROT_WRITE` is what sets the writeable/dirty
     state; if the gate turns out to need a real `MAP_SHARED` writable file,
     the fallback is any O_RDWR file the sandbox allows, e.g. a `/tmp` or
     `shm_open` object only if it is a real vnode, not tmpfs).
   * `mmap(0x4000000000, 0x16000, PROT_READ|PROT_WRITE,
     MAP_PRIVATE|MAP_FIXED|MAP_PREFAULT_READ (0x40012), fd, 0)`; verify the
     return is `0x4000000000`.
   * `mincore(0x4000000000, 0x1000, vecpre)` → expect resident (`vec[0]&1`).
   * Build a ROP chain in the arena, `write` it to a socketpair, `read` it back
     into `0x4000000000+0x14000` (the thread stack top page, file offset 0x14000,
     pindex 5 — above the range that will be freed).
   * `thr_new(param, 0x68)`:
     `start_func = pop_rax`, `stack_base = 0x4000000000`,
     `stack_size = 0x14000`, `tls = zeroed page`, `child_tid/parent_tid` valid.
     `thr_new` sets `rsp = (base+size)&~0xf - 8`, writes a 0 sentinel at
     `0x400013ff8`; `pop_rax` eats it and returns to the chain at
     `0x400014000`.
   * Thread chain: `pop_rax 0x26c`, six zero arg pops, `syscall_wrapper`,
     then the `thr_exit` stub (`libkernel_web 0x1b6d0`). At the `syscall`,
     `rsp = 0x400014078`, so
     `A = (0x400014078-0x80)&~0x3fff = 0x400010000`,
     `npages = (0x400010000-0x400000000)>>14 = 4`,
     `start = entry->offset>>14 = 0` → frees pindexes 0..3, i.e. the first
     0x10000 bytes of the font's page cache. The chain page (pindex 5) is not
     touched.
   * `nanosleep(50 ms)`, then `mincore(0x4000000000, 0x1000, vecpost)`, then
     `getpid()` as a liveness control.
   * To disambiguate "PTE stale" from "PTE unmapped and re-faulted from the
     file (same bytes)", add a reclaim step: after the thread exits, `mmap` a
     large anonymous spray and fill it via `read()` from a socketpair, then read
     `0x4000000000` via `read_memory`. If the font bytes changed, the stale PTE
     is confirmed. If they are unchanged, run the spray first and re-read; the
     definitive positive is `mincore_post` non-resident **and** a later content
     change.

2. Expected results:

| Observation | Meaning |
|---|---|
| `ret = 0`, `vecpost` non-resident, mapping still readable with original bytes | object-side removal happened; PTE stale but page not yet reused (positive, needs spray) |
| `ret = 0`, mapping content changes after spray | **confirmed physical-page UAF** |
| `ret = 0`, `vecpost == vecpre`, content unchanged | gate not satisfied (object not vnode / not `OBJ_MIGHTBEDIRTY`) — re-test with `MAP_SHARED` on a writable file |
| `ret = -1` with `ENOSYS`/`EPERM` | syscall filtered (not expected) |
| WebContent dies, main thread unaffected | thread/stack setup bug, not a kernel issue |
| kernel panic | the handler or callee misbehaved (not expected: pindex math is bounded to our entry) |

3. Safety properties: the target is a dedicated `thr_new` thread; the freed
   range is inside our own file mapping; the chain lives in a page above the
   freed range; the main thread's stack is never a target; the worst case is a
   WebContent crash (child process) plus loss of a system font's cached pages.

Failure modes to watch: `thr_new` requires `param_size <= 0x68` and a writable
stack top (the sentinel write); `MAP_PREFAULT_READ` is required so pages are
resident for `vm_page_lookup`; if the OTF path is not readable from the
WebContent sandbox, the probe dies at `open` and no conclusion is possible.

---

## 5. Verdict (confidence-ranked)

1. **High — the handler is argument-free, unprivileged, uses user `rsp`, and
   always returns 0.** Verified from the entry stub, trapframe layout and
   handler bytes.
2. **High — anonymous stacks are a no-op** because the object-side helper only
   processes `type <= OBJT_VNODE && OBJ_MIGHTBEDIRTY`. The first audit's
   "normal anon/vnode/device mapping is affected" and the "self-DoS on your own
   stack" framing are wrong; the anon-stack probe (probe72) cannot work.
3. **High — for a vnode mapping the call is the object half of
   `madvise(MADV_FREE)` without `pmap_advise`**, i.e. pages freed with live
   PTEs. This is the real bug and matches the "dangling user mapping" hypothesis.
4. **Medium-high — it is a physical-page (user) UAF**, exploitable for a
   read-only alias with `MAP_PRIVATE`, read/write with a writable `MAP_SHARED`
   file. Turning it into kernel R/W requires page-table/object reclaim; not
   demonstrated.
5. **Low — the submap/type-confusion angle.** The `type <= 1` gate makes a
   `vm_map_t` "object" almost certainly skip; de-prioritise it.
6. **Unknown — whether every vnode mapping sets `OBJ_MIGHTBEDIRTY`.** The
   `MAP_PRIVATE|PROT_WRITE` + `MAP_PREFAULT_READ` font mapping should; if the
   first run shows no effect, retry with a writable `MAP_SHARED` file before
   concluding the primitive is unreachable.

**Recommendation:** one boot, with the file-backed probe (probe74 shape) plus a
reclaim spray. It is the single most informative test: `mincore` pre/post plus
post-spray content of `0x4000000000`. Do not spend the boot on the anonymous
stack variant.
