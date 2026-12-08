# Static audit — VFS/VM object lifetime, PS5 14.00 (WebContent, uid 1)

**Status:** read-only static subagent pass, 2026-12-07. No hardware, no console, no
commits/pushes/uploads. Only this file was written.
**Target:** `dump/kernel_1400/kernel_1400.elf` (`J03984597`, Sep 9 2026). Text LOAD
`0xffffffff80210000` @ file `0x10000`; VA→file = `VA − 0xffffffff80200000` for the text
LOAD, `0xffffffff80ef0000` @ `0xcf0000` for rodata, `0xffffffff81c95000` @ `0x1a95000`
for RW. Cross-check only: `dump/kernel.elf` (14.22, `J04018345`).
**Method:** capstone 5 on the raw bytes for every load-bearing claim; function boundaries
from `dump/ghidra_out/functions_full.csv`; symbol recovery by RIP-xref to the
`__func__`/`W:/Build/…` strings in rodata (the image has no symbol table). Syscall
presence from `dump/sysent_1400.csv`/`dump/tmp_diff/sysent_oct.csv`.
**Prior work read first and not re-claimed:** `subagent_vfs_ipc_hunt.md`,
`subagent_vm_mmap.md`, `subagent_vm_phys_reverify.md`, `subagent_dev_mmap_phys.md`,
`subagent_pagecache_weaponize.md`, `subagent_sendfile_oob.md`,
`subagent_rtsock_stack_frame.md`, `rtsock_recoverscope_oob.md`,
`subagent_uaf_field_frees.md`, `subagent_concurrency_1422.md`,
`subagent_full_sysent_reachability.md`, `subagent_capability_census.md`,
`bug_class_coverage.md`, `subagent_pfs_audit.md`.

---

## 0. Verdict

**No deterministic, single-threaded UAF / double-free / OOB / type-confusion was found in
the VFS/VM lifetime class.** The object model is a faithful FreeBSD 11.4 port with the
16 KiB page size; the one place where the refcount model *looks* broken (unionfs aliasing
its vnode's `v_object` to the underlying vnode's object) is explicitly repaired by
`vm_mmap_vnode`, and I verified the repair in this image.

**One real ordering defect was found**, and it is the best remaining candidate:

> On a `ftruncate`/`truncate` shrink, `pfs_setattr` **frees the file's disk blocks first**
> (`truncate_file`, `0x80b48020`) and only then invalidates the page cache/mapping
> (`vnode_pager_setsize`, `0x808b3700`). The `vm_object`'s `vnp_size`/`size` therefore
> still describe the **old** file during the block-free loop. A concurrent fault or
> pageout in that window passes `vnode_pager_haspage()`/`pfs_putpages()` and can
> instantiate or write a page backed by a block that has just been freed (and possibly
> reallocated). Single-threaded use is safe because `vnode_pager_setsize` runs in the same
> syscall; the exposure is multi-threaded (needs `thr_new`, which is reachable).

Confidence: ordering **PROVEN** (instruction order and object fields); effect **INFERRED**;
trigger **HYPOTHESIS** (race; window width unmeasured). It is a disk/page-cache lifetime
bug, not a kernel metadata free — even if won, the strongest deterministic effect I can
argue is a stale/foreign page read or a write-back to a freed block, i.e. sandbox
data disclosure / filesystem corruption, not kernel R/W.

---

## 1. Object-model facts re-derived from this image

All offsets below are from the bytes, not from Ghidra names. Page size is `0x4000`.

| object | field | offset | evidence |
|---|---|---:|---|
| `vnode` | interlock mtx | `+0xb0` | `0x80c39b97 lea r14,[rdi+0xb0]; call mtx_lock 0x806cf300` |
| `vnode` | `v_object` | `+0xf8` | `0x808b2dfe mov [rbx+0xf8],r14` (alloc); `0x808b2ed2 mov [r14+0xf8],0` (dealloc); `0x80cbec98 mov [vp+0xf8],0` (unionfs_inactive) |
| `vnode` | `v_holdcnt` | `+0x1bc` | `0x80751fab cmp dword [rdi+0x1bc],0` (vhold/vdrop path) |
| `vnode` | `v_usecount` | `+0x1c0` | `0x80752b7d lock xadd [rbx+0x1c0],-1`; `0x80753c25 cmp dword [r15+0x1c0],0` (vrecycle gate) |
| `vnode` | `v_iflag` | `+0x1c4` | `0x80752017 mov r14d,[rbx+0x1c4]; test 0x1000` (VI_DOOMED) |
| `vnode` | `v_type` | `+0x1d4` | `0x80cdedc6 cmp dword [r14+0x1d4],1`; `0x80b0ae79 cmp dword [rbx+0x1d4],4` |
| `vm_object` | lock | `+0x18` | `0x808b3721 lea r15,[r14+0x18]; call 0x809e30f0` (VM_OBJECT_WLOCK) |
| `vm_object` | `size` (pages) | `+0x88` | `0x808b3766 mov rdx,[r14+0x88]`; `0x808b3833 mov [r14+0x88],r12` |
| `vm_object` | `ref_count` | `+0x94` | `0x808b2dac inc dword [r14+0x94]`; `0x8066a96a mov [r13+0x94],eax` |
| `vm_object` | `type` | `+0x9d` | `0x808b2d83 mov byte [r14+0x9d],5` (OBJT_DEAD) |
| `vm_object` | `flags` | `+0xa0` | `0x808b2ccc mov eax,[r14+0xa0]; test al,8` (OBJ_DEAD) |
| `vm_object` | `handle` (vnode) | `+0xe8` | `0x808b2d45 mov [r14+0xe8],rbx`; `0x808b2e3d mov r14,[rdi+0xe8]` |
| `vm_object` | `vnp_size` | `+0x158` | `0x808b3742 mov rax,[r14+0x158]; cmp rbx,rax`; `0x808b382c mov [r14+0x158],rbx` |
| `vm_object` | `paging_in_progress` | `+0xa8` | `0x8066bdf1 cmp dword [rdi+0xa8],0` |

Function map (this image):

| role | VA |
|---|---|
| `vnode_pager_alloc` | `0xffffffff808b2c70` |
| `vnode_pager_dealloc` | `0xffffffff808b2e20` |
| `vnode_pager_setsize` | `0xffffffff808b3700` |
| `vnode_pager_generic_getpages` | `0xffffffff808b3a80` |
| `vop_stdgetpages` (calls generic) | `0xffffffff80537a40` |
| `vm_object_deallocate` (incl. `vm_object_vndeallocate`) | `0xffffffff8066a520`, vnode branch `0x8066a926` |
| `vm_object_page_remove` | `0xffffffff8066bde0` |
| `vm_mmap_vnode` | `0xffffffff80cded30` |
| `vref` (as used by alloc) | `0xffffffff80752a60` |
| `vputx` (`vput`=2, `vunref`=3) | `0xffffffff80752b30`; wrappers `0x80752e40`/`0x80752e50` |
| `vrecycle` (gated on `v_usecount==0`) | `0xffffffff80753c00` |
| `vclean` | `0xffffffff807536d0` |
| `vgonel` (calls vclean) | `0xffffffff80753bc0` |
| `vrele` | `0xffffffff80752b20` |
| `sys_ftruncate` → core | `0xffffffff806f5980` → `0xffffffff806f5830` (indirect `fo_truncate`) |
| `pfs_setattr` | `0xffffffff80c312a0` |
| `pfs truncate_file` | `0xffffffff80b48020` |
| `pfs extend_file` | `0xffffffff80b475d0` |
| `pfs_inactive` | `0xffffffff80c39000` |
| `pfs_putpages` | `0xffffffff80c39970` |
| `unionfs_inactive` | `0xffffffff80cbec90` |
| `unionfs_reclaim` | `0xffffffff80cbecb0` |
| `unionfs_noderem` | `0xffffffff80c5aee0` |
| `unionfs_open` (v_object assign) | `0x80cbc9e1`–`0x80cbc9ec` |
| `sys_revoke` | `0xffffffff80b0adf0` |

---

## 2. Ranked candidates

Legend: reach = uid-1 WebContent; `thr_new` (syscall 455) is reachable and safe per
`subagent_vfs_ipc_hunt.md` §6.10, so a second thread is available.

| # | Syscall / handler | Object | Defect | Effect | Reach | Confidence |
|---|---|---|---|---|---|---|
| 1 | `ftruncate` 480 / `truncate` 479 → `pfs_setattr 0x80c312a0` | `pfs_inode` block map + `vm_object` page cache of a mapped file | blocks are freed by `truncate_file` (`0x80c320b1`) **before** `vnode_pager_setsize` (`0x80c320fe`) removes the object's pages / `pmap_remove_all`s the PTEs; during the loop `vnp_size` is still the old size | a concurrent fault re-instantiates a page through `VOP_BMAP`/`dread` of a *freed* block; a concurrent pageout (`pfs_putpages` clamps to the still-old `vnp_size`) writes a dirty page into a freed/reallocated block | writable jail tree (`/user/system/webkit/webbrowser`, probes 553-559), second thread needed | ordering **PROVEN**; pager lock-freedom **PROVEN** (§7); effect **INFERRED**; trigger **HYPOTHESIS** (window width unmeasured) |
| 2 | same, error path | `pfs_inode` + `vm_object` | `ip->i_size` and the inode's cached size are advanced to the new length *before* `truncate_file`; if `truncate_file` returns an error the code jumps to the error return at `0x80c3210c` and **skips** `vnode_pager_setsize`, leaving `vnp_size`/object `size` at the old value while `stat` reports the new size | stale pages beyond the new EOF remain mapped/valid; a later `read`/fault can see bytes past `st_size`; wrong SIGBUS boundary on a subsequent shrink | single-threaded (force `truncate_file` error, e.g. a metadata/CMP failure) | mechanism **INFERRED** (both stores and the skip are visible); reachability of an error return **HYPOTHESIS** |
| 3 | `close(2)` + `mmap` on a unionfs file | unionfs vnode `U`, its `unionfs_node`, `vm_object` | `unionfs_inactive` sets `U->v_object = NULL` and calls `vrecycle`; `unionfs_close`/`open` copy the target's `v_object` into `U`; if `U` ever owned its own object (the target's `v_object` was `NULL` at open), that object loses its only pointer and its pages are never terminated | orphaned `vm_object` + page leak; a later `mmap` of the same file returns `EINVAL` because `vm_mmap_vnode` rejects `obj == NULL` | union mount (sandbox root), single-threaded | code **PROVEN**, impact low (leak/DoS), no UAF |
| 4 | `mmap` 477 / `mmap2` 725 / `munmap` 75 | vnode ↔ `vm_object` refcount | apparent unionfs mismatch: `vnode_pager_alloc` takes `vref` on the vnode it is given, but `vnode_pager_dealloc`/`vm_object_vndeallocate` release the **object handle** vnode | would be a vnode usecount underflow and premature reclaim — **does not happen** | — | **PROVEN SAFE** (see §3.1) |
| 5 | largepage `shm` prefault (CVE-2026-127744) | physical page → stale PTE | not re-litigated; prior report found the feature fingerprints absent | — | stubbed (`shm_open` 482) | **HYPOTHESIS**, no probe |

### 2.1 Candidate 1 in detail — the truncate ordering window

`pfs_setattr` shrink branch, `0x80c3201f` onward (bytes abbreviated to the call sequence):

```
80c3201f  mov rax,[rbp-0x78]        ; vap
80c32027  mov rax,[rax+0x20]        ; vap->va_size
80c3202b  mov rcx,[rdx+0xf8]        ; ip's size cache
80c32032  mov [rcx+8],rax           ; cache the NEW size
80c3203d  mov rax,[rdx+0x68]        ; ip->i_size (old)
80c32041  cmp rax,[rcx+8]
80c32045  jbe 0x80c32103            ; not a shrink -> skip
...
80c3209c  mov rsi,rcx
80c320b1  call 0xffffffff80b48020   ; truncate_file(): free blocks, update i_size
...
80c320e7  call 0xffffffff807515a0   ; block-count/geometry helper
80c320fa  mov rsi,[rcx+0x68]        ; ip->i_size (NEW)
80c320fe  call 0xffffffff808b3700   ; vnode_pager_setsize(vp, new size)
```

and `vnode_pager_setsize` only removes pages because `nsize < vnp_size` and
`nobjsize < object->size`:

```
808b3742  mov rax,[r14+0x158]       ; object->vnp_size (still OLD here)
808b3749  cmp rbx,rax
808b374c  je  808b383a              ; same size -> no invalidation
808b3752  lea r12,[rbx+0x3fff]; sar r12,0xe    ; nobjsize(new)
808b3766  mov rdx,[r14+0x88]        ; object->size
808b376d  cmp r12,rdx
808b3770  jae 808b377f              ; nobjsize >= size -> skip page_remove
808b377a  call 0xffffffff8066bde0   ; vm_object_page_remove(obj, nobjsize, size, 0)
808b382c  mov [r14+0x158],rbx       ; vnp_size = new
808b3833  mov [r14+0x88],r12        ; size      = new
```

`vm_object_page_remove` is the correct destructive helper — for each page it calls the
per-page pmap teardown `0xffffffff80aef5e0` (`0x8066bed7`) before freeing the page via
`0xffffffff80db10e0` (`0x8066bf30`), so **after** `setsize` returns there is no stale PTE.
The defect is purely that the block free happens first.

Why the fault is not serialised by the vnode lock: `ftruncate` holds the vnode exclusively
(`vn_truncate` shape: `fo_truncate` → `VOP_SETATTR` with `va_size`), but the fault path is
`vm_fault → vm_pager_get_pages → vnode_pager_getpages → VOP_GETPAGES` and the generic
implementation `vop_stdgetpages 0x80537a40` only repacks the args and tail-calls
`vnode_pager_generic_getpages 0x808b3a80`; it takes **no vnode lock and no vnode range
lock**. So a fault is free to run while `pfs_setattr` is between the two calls, and
`vnode_pager_haspage()` still returns TRUE because `vnp_size` is old.

Pageout is likewise unsynchronised at this level: `pfs_putpages 0x80c39970` re-reads
`vnp_size` (`0x80c39a01 mov r14,[r13+0x158]`) under the object lock and clamps with it, so
in the window it will still write the full old range to the just-freed block numbers.

Widening: the window is the block-free loop, so use a large extent (the writable tree
accepts up to 2^44 per probes 553-559). A second thread (`thr_new`) can loop
`madvise(MADV_DONTNEED)` + touch on the mapping tail so faults land in the loop; the
truncating thread does `ftruncate(fd, smaller)`.

What it is *not*: it does not free a `vm_page` while a PTE references it (`setsize` does
the pmap teardown), and it does not free the vnode or the `vm_object`. So it cannot give
kernel R/W by itself.

---

## 3. Ruled out, with the check that makes it safe

### 3.1 unionfs `v_object` aliasing cannot underflow the vnode refcount

`unionfs_open` assigns `U->v_object = target->v_object`
(`0x80cbc9e1 mov rax,[r15+0xf8]; 0x80cbc9ec mov [rcx+0xf8],rax`), where
`target` is the upper or lower vnode. The `vm_object`'s `handle` is therefore the
underlying vnode `L`, not the unionfs vnode `U`. This looks like a refcount mismatch
(`vnode_pager_alloc` does `vref` on its argument; `vnode_pager_dealloc` /
`vm_object_vndeallocate` release `object->handle`), but `vm_mmap_vnode` repairs it:

```
80cdedd2  mov rdi,[r14+0xf8]        ; obj = U->v_object
80cdedef  test rdi,rdi ; je EINVAL  ; no object
80cdee03  cmp byte [rdi+0x9d],2     ; obj->type == OBJT_VNODE?
80cdee19  cmp qword [rdi+0xe8],r8   ; obj->handle == U ?
80cdee20  je  80cdee84              ; yes -> use U
80cdee25  mov rdi,r8                ; no  -> vput(U)
80cdee39  call 0xffffffff80752e40   ;        vput(U)
80cdee3e  mov rbx,[r12+0xe8]        ;        vp = obj->handle (L)
80cdee4f  call 0xffffffff80752770   ;        vget(L)
...
80cdef30  call 0xffffffff808b4f00   ; vm_pager_allocate(OBJT_VNODE, vp, ...)
```

So the object always gets its reference on the same vnode it later releases.
`vnode_pager_alloc` existing-object path: `0x808b2dac inc dword [r14+0x94]` then
`0x808b2ddc call 0x80752a60` (`vref`); dealloc: `0x808b2e3d mov r14,[rdi+0xe8]`,
`0x808b2ed2 mov [r14+0xf8],0`, `0x808b2f13 call 0x80752e50` (`vunref`). Matched.
`vm_object_vndeallocate` (`0x8066a926`) does `dec [obj+0x94]` and `vrele([obj+0xe8])`.
Matched.

### 3.2 A mapped vnode cannot be reclaimed under the mapping

`vref` in `vnode_pager_alloc` raises `v_usecount`. `vrecycle` (`0x80753c00`) only calls
`vgonel` when `v_usecount == 0` (`0x80753c25 cmp dword [r15+0x1c0],0; jne skip`), so
`VOP_RECLAIM`/`vclean` (and the `v_object` teardown at `0x80cb5700`:
`0x80cb570b mov r14,[rdi+0xf8]` … `0x80cb5784 mov [rbx+0xf8],0`) cannot run while a
mapping holds an object reference. `pfs_inactive 0x80c39000` and
`unionfs_inactive 0x80cbec90` both funnel into that same `vrecycle` gate.

### 3.3 Truncate does invalidate pages and PTEs (single-threaded)

Covered in §2.1: `vnode_pager_setsize` is present in `pfs_setattr` and calls
`vm_object_page_remove(obj, nobjsize, size, 0)` which pmap-tears-down before freeing.
This is the negative for the "page cache page invalidated under a mapping" shape in the
non-racy case.

### 3.4 `mmap` of a file, then `unlink`, then fault

The mapping reference is on `object->handle`; unlink sets `nlink == 0` but the vnode is
not reclaimed while the object exists; `vnode_destroy_vobject`/`vnode_pager_dealloc`
(`0x808b2e20`) clears `handle`, marks the object `OBJT_DEAD`, and releases the handle only
when the vnode is actually cleaned. Faults after that hit `vnode_pager_haspage`, which
returns FALSE for a `NULL`/`VI_DOOMED` handle (the `vp->v_iflag & VI_DOOMED` tests at the
top of the generic paths), producing SIGBUS — the stock behaviour, not a UAF.

### 3.5 `revoke(2)` is device-only

`sys_revoke 0x80b0adf0`: `cap_check(0x2ab)`, `namei`, then
`0x80b0ae79 cmp dword [rbx+0x1d4],4; jne EINVAL` — type `VCHR` only, so it reaches the
devfs `d_revoke` path and not a regular-file vnode. The jail's cdev surface is already
closed (`subagent_cdev_mmap_poll_rw.md`, `subagent_devioctl_fresh.md`).

### 3.6 Absent / stubbed syscalls in scope

`dump/sysent_1400.csv` has **no** `copy_file_range`, `fspacectl`, `posix_fallocate`,
`fallocate`, `posix_fadvise`, `readahead` rows; numbers 530/531 are `obs_{` → the
`0x8076aa20` SIGSYS+ENOSYS stub. `sendfile 393` is present but already closed
(`subagent_sendfile_oob.md`; page-cache write, asset-only). `msync`/`mincore`/`mprotect`/
`madvise`/`munmap` length arithmetic and the `shm` pager were re-checked in
`subagent_vm_mmap.md` §4 and are gated/behavioural-only. `getdents`/`readdir`,
`pathconf`, `statfs`/`fstatfs` were audited in `subagent_vfs_ipc_hunt.md` §6 and are
bounded or cap-gated.

### 3.7 Already-closed items (cited, not re-litigated)

PFS/DPFS2 block math (probes 553-559), CVE-2026-49418 device pager, CVE-2026-127748
page-cache byte write, physhm/blockpool/dmem mmap, `shm`/`ksem` name prefix, rtsock
`sa6_recoverscope`, cdev `d_mmap`/`d_poll`/`d_read`/`d_write`/`d_ioctl`/`d_kqfilter`.

### 3.8 Why this class stays negative

The vnode/`vm_object` ownership invariants are enforced at the two places that matter in
this image: `vm_mmap_vnode` redirects to `obj->handle` before `vm_pager_allocate`, and
`vrecycle` refuses to reclaim a vnode with a non-zero usecount. The FreeBSD 11.4 code
already has the `v_object`/`handle` split precisely to support filesystems (unionfs,
tmpfs) that alias objects. Sony changed the page size and added CFI on indirect ops
(e.g. the transaction thunks at `0x80e25e80`/`0x80e25f10` do
`sub;ror 3;cmp 0x703;ja` before `jmp rcx`), but not these invariants.

---

## 4. Best safe oracle (if candidate 1 is pursued)

**Stage A — single-threaded invalidation check (safe, no race, no privileged file).**
In the confirmed writable tree (`/user/system/webkit/webbrowser`, probes 553-559):
`open(O_CREAT|O_RDWR)` a 16 MiB file; `mmap(MAP_SHARED, PROT_READ)`; touch page 0 and the
last page; `ftruncate(fd, 0x4000)`; then `mincore()` the mapping.
Correct kernel: the tail pages report not-resident (they were removed by
`vm_object_page_remove`) and touching them is SIGBUS. If they still report resident and
readable with the old pattern, `vnode_pager_setsize` did not run — that is the
deterministic form of candidate 2 and needs no race. This probe only touches a
self-created file and cannot corrupt anything.

**Stage B — the race (only if Stage A passes and a static check says `pfs` getpages is
lock-free).** Two `thr_new` threads: A loops `ftruncate(fd, 0)` then rewrites a sparse
file (large extent so the free loop is long); B loops `madvise(mapping, MADV_DONTNEED)` on
the tail page then reads it while holding a SIGBUS handler. Positive: a read that returns
the old pattern (or any non-zero data) *after* A's `ftruncate` returned. A secondary,
weaker positive is a `dmesg`/beacon from the filesystem (bad block metadata). This one can
write into a freed block via pageout, so it is only appropriate on a scratch file in a
disposable writable area, never on `/user` or an app asset.

---

## 5. Single next step, and is a boot worth it?

**Answered — see §7.** The pfs `vop_vector` was located, `vop_getpages` resolves to
`pfs_getpages 0x80c39860`, and neither `pfs_getpages` nor `pfs_putpages 0x80c39970`
acquires the vnode lock or the vnode range lock: each takes only
`VM_OBJECT_WLOCK(object+0x18)`. The pfs ftruncate-shrink race is therefore **open** at
the VOP layer; the exclusive vnode lock held by `ftruncate` does not serialize faults or
pageout against `pfs_setattr`.

**Revised next step:** Stage A (the single-threaded `mincore` invalidation oracle in §7)
is cheap and safe, but on the present byte evidence it should *pass*, because
`vnode_pager_setsize` does run at the end of `pfs_setattr`. The load-bearing question is
now the window width, not the mechanism. The only way to answer it is Stage B (two
`thr_new` threads, fault-hammer vs `ftruncate` shrink) on a scratch file.

**Boot?** Yes, one boot is now justified — Stage A then Stage B, self-owned scratch file
only. Expected payoff remains FS-local data disclosure / corruption, not kernel R/W; do
not spend the boot expecting a kernel primitive.

---

## 6. Address index (14.00 VAs)

```
page cache / pager
  808b2c70 vnode_pager_alloc        808b2dac inc ref_count   808b2ddc vref
  808b2e20 vnode_pager_dealloc      808b2e3d handle          808b2ed2 vp->v_object=0
  808b2f13 vunref(handle)           808b3700 vnode_pager_setsize
  808b3742 vnp_size cmp             808b377a vm_object_page_remove
  808b382c/3833 store vnp_size/size 808b3a80 generic_getpages
  80537a40 vop_stdgetpages          8066bde0 vm_object_page_remove
  8066bed7 pmap teardown            8066bf30 vm_page_free
  8066a520 vm_object_deallocate     8066a926 vndeallocate (vrele handle)

vnode refs
  80752a60 vref   80752b20 vrele   80752b30 vputx
  80752e40 vput   80752e50 vunref  80753c00 vrecycle (v_usecount gate)
  807536d0 vclean 80753bc0 vgonel   80cb5700 v_object teardown in vclean

mmap
  80cded30 vm_mmap_vnode           80cdee19 obj->handle == vp check
  80cdee39 vput(vp)                80cdee4f vget(handle)

pfs / unionfs
  80c312a0 pfs_setattr             80c320b1 truncate_file   80c320fe vnode_pager_setsize
  80b48020 truncate_file           80b475d0 extend_file
  80c39000 pfs_inactive            80c39860 pfs_getpages   80c39970 pfs_putpages
  808b2f70 vnode_pager_getpages    827a8740 vop_getpages slot (thunk 80467a98)
  80cbec90 unionfs_inactive        80cbecb0 unionfs_reclaim
  80c5aee0 unionfs_noderem         80cbc9e1/ec unionfs_open v_object assign

syscalls
  806f5980 sys_ftruncate -> 806f5830   80b0adf0 sys_revoke (v_type==VCHR only)
```

---

## 7. Follow-up (2026-12-07) — pfs `vop_vector`, getpages/putpages lock check

**Answer: the race is OPEN.** pfs has its own `vop_getpages` and it is lock-free with
respect to the vnode, as is `pfs_putpages`; `ftruncate`'s exclusive vnode lock does not
serialize a fault or pageout against `pfs_setattr`.

### 7.1 Locating the pfs `vop_vector`

The vector is **not** an array of raw function VAs. It is an array of 5-byte CFI
`e9 rel32` thunks, and the table lives in the RW LOAD:

| slot | table VA | entry | thunk → target |
|---|---|---|---|
| `vop_setattr` | `0xffffffff827a8648` | `0xffffffff80467a08` | `0xffffffff80c312a0` `pfs_setattr` |
| `vop_inactive` | `0xffffffff827a86d8` | `0xffffffff80467a68` | `0xffffffff80c39000` `pfs_inactive` |
| `vop_bmap` | `0xffffffff827a8710` | `0xffffffff80467a88` | `0xffffffff80c39770` |
| `vop_strategy` | `0xffffffff827a8718` | `0xffffffff80467a90` | `0xffffffff80c39820` |
| **`vop_getpages`** | **`0xffffffff827a8740`** | **`0xffffffff80467a98`** | **`0xffffffff80c39860`** |
| `vop_putpages` | `0xffffffff827a8750` | `0xffffffff80467aa0` | `0xffffffff80c39970` `pfs_putpages` |

(`vop_inactive`/`vop_reclaim`/`vop_lock`/`vop_unlock`/`vop_bmap`/`vop_strategy`/
`vop_getpages`/`vop_putpages` are the consecutive non-NULL slots at
`0x827a86d8`…`0x827a8750`. The RW table is sparse — there are NULL filler slots between
some ops — so the getpages assignment rests on two independent facts: `0x80c39860` is the
last non-NULL slot before the known `pfs_putpages`, and its body is a getpages
implementation (vm_page array + `rtvals`/behind/ahead, `vnp_size` clamp, per-page read).
It is reached through the thunk `0x80467a98`, not directly.)

### 7.2 `pfs_getpages 0xffffffff80c39860` — object lock only

```
80c3986e  mov rax,[rdi+8]        ; a_vp
80c39872  mov r12,[rdi+0x10]     ; a_m[] (page array)
80c39876  mov rcx,[rdi+0x20]     ; a_rbehind -> *0
80c39885  mov rcx,[rdi+0x28]     ; a_rahead  -> *0
80c39894  test byte [rax+0x1c4],0x80   ; VI_DOOMED
80c398a6  mov r15,[rax+0xf8]     ; object = vp->v_object
80c398b7  lea r14,[r15+0x18]     ; &object->lock
80c398be  call 0xffffffff809e30f0      ; VM_OBJECT_WLOCK(object)
80c398db  mov rax,[r12]          ; m[0]
80c398e4  mov rax,[rax+0x28]     ; m[0]->pindex
80c398e8  shl rax,0xe
80c398ec  cmp rax,[r15+0x158]    ; pindex*16K vs object->vnp_size
80c398f3  jge 0x80c39947         ; >= EOF -> rtval = 4 (VM_PAGER_BAD)
80c398f5  mov r15,[r15+0xe8]     ; handle vnode = object->handle
80c39905  call 0xffffffff809e38f0      ; VM_OBJECT_UNLOCK(object)
...
80c39924  mov rsi,[r12+r14*8]    ; m[i]
80c39927  call 0xffffffff80b55be0      ; per-page block read (ip = vp->v_data)
```

No `vn_lock`, no `VOP_LOCK`, no `vn_rangelock_*`, no `vget` in the function. The only
lock is the `vm_object` lock. The page selection and the EOF clamp both happen **before**
the per-page helper is called, so whether the helper locks is irrelevant to the race: the
decision has already been made with the stale `vnp_size`.

**Caller side:** `vnode_pager_getpages 0xffffffff808b2f70` (the `pgo_getpages` for
OBJT_VNODE) takes `vp = object->handle` (`0x808b2fa7 mov r14,[rdi+0xe8]`), **drops** the
object lock (`0x808b2fb1 call 0x809e38f0`), builds `vop_getpages_args` with that `vp` and
the page array, and dispatches through `vp->v_op`
(`0x808b2fdd mov rdi,[r14+8]`; `0x808b2fe1 call 0xffffffff80798410`), then re-locks the
object. There is no `vn_lock`/`vget` anywhere in it. So the VOP is entered with the vnode
unlocked, while `ftruncate` holds it `LK_EXCLUSIVE` (via `vn_truncate`); the two do not
contend.

The helper does have its own inode-size re-check:

```
80b55c0a  mov r12,[rdi+0x10]     ; ip = vp->v_data
80b55c0e  mov rbx,[rsi+0x28]     ; page pindex
80b55c12  mov ecx,[r12+0x84]     ; ip flags
80b55c1a  shl rbx,0xe            ; page byte offset
80b55c23  mov rdi,[r12+rax*8+0x68] ; ip->i_size (or ip+0x70, flag-selected)
80b55c2d  cmp rdi,rbx
80b55c30  jbe 0x80b55fee         ; page offset >= size -> EINVAL
```

but `truncate_file` updates `ip->i_size` **after** the free:

```
80b4804c  mov r8,[rdi+0x68]      ; old i_size
80b48122  mov rdi,r15
80b48128  call 0xffffffff80b48490      ; free the tail block range
80b4816a  mov [r14+8],rbx        ; cached size = new
80b4816e  mov [r15+0x68],rbx     ; ip->i_size = new   <-- AFTER the free
```

and `pfs_setattr` only calls `vnode_pager_setsize` at `0x80c320fe`, after
`truncate_file` returns. So during the whole free loop the inode still reports the old
size, and the reader's re-check passes for the pages being freed.

### 7.3 `pfs_putpages 0xffffffff80c39970` — object lock only

```
80c39990  mov r13,[rdx+0xf8]     ; object = vp->v_object
80c399de  lea rdi,[r13+0x18]
80c399f6  call 0xffffffff809e30f0      ; VM_OBJECT_WLOCK(object)
80c39a01  mov r14,[r13+0x158]    ; vnp_size (still OLD in the window)
80c39a19  cmp rdx,r14            ; clamp the write range to vnp_size
80c39ab6  call 0xffffffff809e38f0      ; VM_OBJECT_UNLOCK(object)
80c39ad5  call 0xffffffff80b56060      ; per-page block write
```

Again no vnode lock / range lock, and the range is clamped with the stale `vnp_size`.
During the window a dirty page beyond the new EOF is still considered in-range and is
written to its (just-freed) block number.

### 7.4 Stage-A oracle (single thread, safe)

Purpose: establish the baseline that `vnode_pager_setsize` invalidation works at all, and
catch the deterministic error-path form (rank 2). All on a self-owned file in the
confirmed writable tree (probes 553-559: `/user/system/webkit/webbrowser`).

1. `open(O_CREAT|O_RDWR, 0600)` a 32 MiB scratch file; `write` a per-page pattern
   `pat(i) = (i*73+0x5a)&0xff` over the whole extent; `ftruncate`/`pwrite` as needed.
2. `mmap(NULL, 32 MiB, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0)`; touch every page so all
   are resident; `mincore(vec, 2048)` → every byte's LSB must be 1.
3. `ftruncate(fd, 0x4000)`; `mincore(vec, 2048)` again.
4. Readback through the mapping at page 1 (SIGBUS expected) and via `pread` (0 expected).

Interpretation:

* **Pass / correct:** `mincore` reports pages `1..2047` **not resident**, and the mapping
  access faults with SIGBUS. This is the expected 14.00 behaviour and means candidate 2's
  error path did not trigger; the only remaining exposure is the race.
* **"Invalidation delayed" (positive):** any page `>= 1` is still reported resident by
  `mincore` **and** still returns the old pattern through the mapping or `pread` after
  `ftruncate` returned. That would be the deterministic form of rank 2 and would need no
  second thread. (On the current bytes I expect this to pass, because
  `vnode_pager_setsize` is present and unconditional on the success path.)

### 7.5 Stage-B race (two threads) — the actual test of rank 1

Primitives: `thr_new` (syscall 455, handler `0xffffffff806407f0`, `thr_param` size ≤
`0x68`) for the second thread; no new object is needed. Scratch file as in Stage A but
larger (256 MiB, still `< 2^44`); `mmap(MAP_SHARED)` and pre-fault the tail pages.

* Thread T (truncator): `ftruncate(fd, 0)` on the 256 MiB file, so `truncate_file`'s free
  loop is as long as possible. Then, to make the cross-file check meaningful,
  `open(O_CREAT|O_RDWR)` a second scratch file B, size 256 MiB, and `write` a distinctive
  pattern `q(i) = 0xa5 ^ (i&0xff)` over it (its blocks reuse A's freed blocks).
* Thread F (faulter): on A's mapping, loop `madvise(addr, 0x4000, MADV_DONTNEED)` then read
  `addr` with a SIGBUS handler installed, and hash whatever comes back; record the first
  page offset whose returned bytes are `pat()` or `q()` after T's `ftruncate` returned.

Expected observables, strongest first:

1. F reads **B's `q()` pattern** at A's old offset → freed-block reuse, cross-file data
   disclosure (a sandbox-relevant read, still FS-local).
2. F reads A's old `pat()` pattern instead of SIGBUS → stale page instantiated from a
   freed block (disclosure of A's own pre-truncate content).
3. Worst case: the pageout side (`pfs_putpages` with the stale `vnp_size`) writes a dirty
   page into a reused block → corruption of B's data or of PFS metadata, up to a
   filesystem panic on a later read.

Window: the `0x80b48490` free loop and the remainder of `truncate_file` /
`pfs_setattr` up to `0x80c320fe`. It is inside one syscall but can be made large with a
big extent; the fault side has to hit an address whose page is not already resident, hence
the `madvise(DONTNEED)`.

**Severity statement:** this is a PFS-local page-cache/block-allocation lifetime bug. Even
a clean win yields data disclosure or filesystem corruption, not kernel memory. Do not run
Stage B against `/user`, an app asset, or anything the browser is using.

### 7.6 Correction to the earlier note

`pfs` does **not** use `vop_stdgetpages 0x80537a40`; it has its own `vop_getpages`
`0x80c39860`. The `vop_stdgetpages` path remains relevant only for filesystems that leave
the slot NULL; it is also lock-free, so the conclusion would have been the same, but the
pfs-specific function is the correct object of record.

