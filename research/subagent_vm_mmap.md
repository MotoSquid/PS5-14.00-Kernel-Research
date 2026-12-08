# Static audit — VM / mapping surface, PS5 14.00

**Status:** fresh subagent pass, 2026-11-30. Static only: no hardware, no commits, no publishing.
**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, unslid, `TEXT_BASE 0xffffffff80210000`,
file offset = VA − `0xffffffff80210000` + `0x10000`), `dump/sysent_1400.csv`.
**Comparison base:** FreeBSD `releng/11.4` `sys/vm/vm_mmap.c`, `vm_map.c`, `vm_object.c`
(fetched to `research/.tmp_decomp/11.4/`). Build path strings in the image
(`W:/Build/J03984597/sys/freebsd/sys/vm/vm_object.c`) confirm the 11.4 lineage.
**Page size:** 16 KiB (`PAGE_SHIFT = 14`), so every `0x3fff`/`0x4000` below is one page.

**Bottom line:** no *new* confirmed kernel write or reachable UAF in this pass. The syscall
wrappers are faithful ports of 11.4 with Sony additions; the additions I could reach are either
correctly gated (bit‑62 / authid / cap 0x2ad) or only give a quota/DoS effect. Two real code
defects are gated behind `cred[0x60]` bit‑62. The one apparent shm deviation (no
`foff >= shm_size` check) is also absent in 11.4, so it is not a regression (H1). Ranked list in
§3.

---

## 1. Method and helper semantics

* Ghidra project copy at `/tmp/opencode/proj_vm` (to avoid the lock held by the concurrent
  version‑tracking job), `dump/tmp_audit/DecompList.java`, `DECOMP_ADDRS=…`; outputs in
  `dump/tmp_audit/out/`.
* Byte‑slice + `objdump -D -b binary -m i386:x86-64 -M intel --adjust-vma=…` wherever the
  decompiler's variable reuse was ambiguous (flags, page rounding, gate constants).
* Helpers re‑confirmed here:

| Addr | Meaning | Evidence |
|---|---|---|
| `0xffffffff80461080` | `fuword64(uva, &val)` (SMAP-safe, faults cleanly) | `stac; mov r11,[rdi]; clac`, range check `uva <= 0x7ffffffffff8` |
| `0xffffffff804614b0` | `subyte(uva, val)` | single byte store, range check |
| `0xffffffff804613c0` | `suword32(uva, val)` | 4-byte store |
| `0xffffffff80e757e0/80e76160` | `rw_rlock/rw_runlock` (vm_map, shm namespace) | lock bodies |
| `0xffffffff806cf300/806cf8a0` | `mtx_lock/mtx_unlock` | — |
| `0xffffffff809e30f0/809e38f0` | `VM_OBJECT_WLOCK/UNLOCK` | type/refcount offsets match `vm_object.c` |
| `0xffffffff80e75020/80e75fb0` | `rw_rlock/rw_runlock` (map read lock) | used by madvise/msync/mprotect |
| `0xffffffff80d05120` | `priv_check_cred(cred, priv)` | jump table, bit‑62 |
| `0xffffffff80810f20` | `(cred[0x60] >> 62) & 1` = privilege bit | confirmed in `subagent_ifioctl_audit.md` |

Syscall handlers receive `(td, uap)` with `uap` a **kernel** array (not a user pointer), so the
argument block itself has no TOCTOU; only pointed‑to buffers are touched, through the helpers.

---

## 2. Per‑target table

Legend: **NEG** = no memory‑safety issue found; **GATE** = real code defect but blocked by a
credential/policy check; **BEHAV** = behavioural deviation, not a primitive; **HYP** = candidate.

| # | Syscall | Handler / core | Verdict | Notes (addresses) |
|---:|---|---|---|---|
| 477 | `mmap` | `0x80cdd960` → core `0x80cdd9d0` | **NEG** | len/offset overflow `0x80cddcc2`; `MAP_FIXED` bounds `0x80cddd8d..b1` (`addr ≥ map->min`, `addr+len ≤ map->max`, carry); anon helper `0x80cdf4b0`; file path `fget` `0x8093a490` → `fo_mmap` dispatch `0x80ce3f70` → `vn_mmap 0x808ba060` → `vm_mmap_vnode 0x80cded30` (f_flag/prot check; SF_SNAPSHOT/IMMUTABLE/APPEND handling `0x80cdefa5..c5`) |
| 725 | `mmap2` | `0x80cde080` jmp `0x80cdd9d0` | **NEG** | thin wrapper; 7th arg is an enum (`extra < 4`), not a length (re‑confirmed against disasm) |
| 74 | `mprotect` | `0x80cde2c0` → `0x804d3e80` | **NEG** | prot transform `prot>>1 & 0x101 | prot & 0x3f7`; `vm_map_protect` enforces `prot ⊆ max_prot`; max_prot is `0x3f3` (no EXEC) for all user maps → W^X |
| 73 | `munmap` | `0x80cde150` → `0x804d10e0` | **NEG** | `len != 0`; `CARRY8(size,start)`; explicit `start ≥ map->min && end ≤ map->max` before `vm_map_remove` |
| 78 | `mincore` | `0x80cde460` | **NEG** | own map only; range `start+round_page(len) ≤ map->max` with carry; `subyte` to user vec (user buffer size is the user's problem); restart-on-timestamp like 11.4; no cred gate, no kernel OOB |
| 65 | `msync` | `0x80cde090` → `0x804d78e0` | **BEHAV** | flag test is correct (`~(flags)&3 != 0` ⇔ reject `ASYNC|INVALIDATE`); error mapping deviates: `KERN_FAILURE(5)` is returned as 5 (treated as success) and `MS_INVALIDATE` returns `EBUSY(4)`; no corruption |
| 75 | `madvise` | `0x80cde3a0` → `0x804d63f0` | **NEG** | behav 0..9 + `MADV_PROTECT(10)`; range check `map->min ≤ addr && addr+len ≤ map->max` + carry; `MADV_PROTECT` → `kern_procctl(0x80d09080)` → `0x80d09320`, priv‑gated in 11.4 |
| 203 | `mlock` | `0x80cde9a0` → `0x80cde9d0` | **GATE/DoS** | only `RLIMIT_MEMLOCK` is enforced (`0x80cdea77` `call 806aae10`), FreeBSD's `npages > vm_page_max_wired` and `v_wire_count` checks are absent; `vm_map_wire` is called with flags `1` (`USER|NOHOLES`) so hole ranges are rejected at `0x804d6e50` |
| 204 | `munlock` | `0x80cdec60` → `0x804d69b0` | **NEG** | `priv_check(0x16a)`; same rounding/carry pattern; `vm_map_unwire` validates |
| 324/325 | `mlockall`/`munlockall` | `0x80cdead0`/`0x80cdebe0` | **NEG** | `priv_check(PRIV_VM_MLOCK)`, flags validated |
| 482 | `shm_open` | `0x80a1c0d0` | **NEG** | 0x400 name buffer, `copyinstr` bounded by remaining size; name prefix `strlcpy`; FNV hash over full string; bucket mutex `0x83cb04e0` held across lookup + object ref++; sentinel `arg0 == 1` creates an unnamed object and never derefs the pointer |
| 483 | `shm_unlink` | `0x80a1c560` → `0x80a1c720` | **NEG** | same mutex held by caller; node + name freed after unlink; object ref dropped; no double free (refcount `obj+0x10`) |
| — | shm mmap | `fo_mmap 0x80a1b1f0` → `0x80cdf4b0` | **NEG** | object ref `0x8066a4a0`, fd r/w→maxprot check, range lock `0x80604830` over `[0,len)`, map, dealloc on error `0x8066a520`; `foff+size` only bounded by `OFF_MAX`, same as 11.4 `uipc_shm.c` (H1) |
| — | shm `ftruncate` | `0x80a1ada0` → `0x80a1b7b0` | **NEG** | shrink calls `0x8066bde0(obj,new,old,0)`; with options 0 the per-page pmap teardown `0x80aef5e0` runs (calls at `0x8066bed7`/`0x8066bf28`), unlike `free_stack`'s options=5 path |
| 548 | `batch_map` | `0x80ce13b0` → commit `0x80ce1900`/`0x804d5cf0` | **NEG** | unbounded `n` = DoS (known); commit re‑checks page alignment, `addr ≥ map->min`, `addr+len ≤ map->max`, carry, and `prot ⊆ entry->prot`; dmem branch (`FUN_80ce2a90`) carries the same authid gate |
| 628 | `mmap_dmem` | `0x80ce2a90` | **GATE** | `0x808114f0`(cred+0x6f bit6 & cred+0x82 bit7), `0x80811530`, `0x80811260` (authid allow/deny list incl. WebContent) → `EPERM`-class; `batch_map` op0 reaches the same function and the same gates |
| 547 | `query_memory_protection` | `0x80cdfa90` | **NEG** | fixed `copyout` of 0x18‑byte record, all fields filled; only own map |
| 572/674 | `virtual_query*` | `0x80ce01a0`/`0x80ce0ed0` | **NEG** | prior audit; VM walk + bounded copyout, no new bug |
| 642 | `get_map_statistics` | `0x80ce3020` | **GATE/HYP** | bit‑62 gate `0x80ce304c`; record 0x68; object pointer is obfuscated `(u32)obj ^ 0x83e37278`; record `copyout` at `0x80ce3603` is performed **while the map lock is held** (unlock is `0x80ce3617`, see H2) |
| 611 | `get_paging_stats_of_all_threads` | `0x80c47490` | **GATE** | bit‑62 |
| 613 | `get_resident_count` | `0x80ce1f60` | **GATE** | bit‑62 |
| 615 | `get_resident_fmem_count` | `0x80ce2150` → `0x80ce2210` | **NEG** | self‑pid bypasses bit‑62; output buffer `memset(0xb0)`; index is `(char)entry[0x14c]` |
| 733 | `get_resident_fmem_count2` | `0x80ce2550` → `0x80ce2210` | **NEG** | arg2 restricted to `{0,10}`, offsets 0/0xa0 inside the zeroed 0xb0 buffer |
| 618 | `get_paging_stats_of_all_objects` | `0x80ce2640` | **GATE** | bit‑62 |
| 671 | `get_page_table_stats` | `0x80ce3e00` | **GATE (bypass)** | see H3; only two `suword32` of counts |
| 620 | `free_stack` | `0x80ce2980` | **dead** | object‑type gate in `0x8066bfe0` (only `OBJT_VNODE` + `OBJ_MIGHTBEDIRTY`; anon skipped) — prior finding stands |
| 653–657, 673 | `blockpool_*` | e.g. `0x80bb7930` | **GATE** | range/limit checks; shares `vm_map_insert/find` and the `DAT_82f98ac0` accounting helpers |

---

## 3. Ranked candidates

### H1 (dismissed) — `shm` has no `foff`/size bound, but that matches 11.4

`shm_mmap` `0xffffffff80a1b1f0`, validation block `0x80a1b278..0x80a1b2a0`, tests only
`objsize <= OFF_MAX && (foff|objsize) >= 0 && foff <= (LONG_MAX ^ objsize)`, i.e.
`foff + objsize <= OFF_MAX`. FreeBSD `releng/11.4` `sys/kern/uipc_shm.c:866-905` does exactly the
same (`objsize > OFF_MAX || foff < 0 || foff > OFF_MAX - objsize`); 11.4 has **no**
`foff >= shm_size` check (older branches did). The object is the default pager; pages above
`obj->size` are sparse and zero-filled on fault (`default_pager_alloc` `0x807b2a70`), and
`shm_truncate` reserves fmem only for the declared size, so mmap+fault can exceed the per‑type
fmem budget. That is the stock design and only a quota/DoS effect. **No deviation, no
primitive.**

---

### H2 (gated) — `get_map_statistics` faults user memory while holding the VM map lock

**Where.** `0xffffffff80ce3020`.
* `FUN_804ce5a0(map)` (map write lock) at `0x80ce30db`;
* inside the entry loop: `FUN_80460e00(local_a0, user_buf + n*0x68, 0x68)` (copyout) at
  `0x80ce3603`;
* `FUN_804ce5f0(map)` only at `0x80ce3617` (the count copyout at `0x80ce36a5` is after the
  unlock).

`copyout` can fault on a non‑resident user destination page, and the fault path re‑enters
`vm_map_lock` on the same map → self‑deadlock / “locking against myself” panic. 11.4 stats
helpers copy out after dropping the lock (cf. `get_resident_count` `0x80ce1f60`, which unlocks at
`0x80ce2053` before both copyouts).

**Gate.** `0x80ce304c` calls `FUN_80810f20(td->td_ucred)`; `test eax,eax; je return 1`. Bit‑62 is
the privilege bit (see `subagent_ifioctl_audit.md` §3.2), so unreachable from WebContent.

**Primitive if the gate were bypassed:** deterministic kernel panic / lockup, not a write.

**Trigger sketch (only meaningful if bit‑62 is obtained):** pass a valid `buf` whose page is
`madvise(MADV_DONTNEED)`’d immediately before the call, count 1.

---

### H3 (gated bypass, no OOB due to invariant) — `get_page_table_stats` self path skips bit‑62

**Where.** `0xffffffff80ce3e00`.
* Outer gate: proceed if `FUN_80cf2190(0) != 0` (`0x80ce3e37`) **or** `proc[0x5d4] > 0x4ffffff`.
* `if (*uap == 0xffffffff) index = proc[0x5c0]; else { if (!bit62) return EPERM; }`
  (bit‑62 call `0x80ce3e6f`). So `arg0 = -1` selects the self path without the privilege bit.
* `index` then feeds `FUN_80bf12d0(index, &a, &b)` `0xffffffff80bf12d0` (called `0x80ce3eca`),
  which does `arr[index*0x10]` on `0x83dea198/0x83dea19c` **without a bound check**, and
  `FUN_80afbe70(index, …)` (`0x80ce3eb5`).

**Why it is still not an OOB.** `proc[0x5c0]` is only writable by `set_vm_container`
`0xffffffff80ce1a60`, whose asm at `0x80ce1a89..0x80ce1aed` accepts only `{0,1}`
(`(v-2) ≥ 0xfffffffd`, `v != -1`) and only after `cap_check(0x2ad)`; reads use the same field.
So `index ∈ {0,1}` and both array lookups stay in the first 2 entries. Also `arg1` must be 1 or 2.

**Primitive:** none as reachable. If some other code ever writes an arbitrary `proc[0x5c0]`, this
becomes an OOB read of two u32 counts that are copyout’d to the caller (KASLR/heap info leak).

---

### H4 (DoS) — `mlock` omits the global wired‑page limits

**Where.** `0xffffffff80cde9d0`.
```
0x80cdea01  add  r14,rbx              ; addr+len
0x80cdea04  lea  r14,[r14+0x3fff]
0x80cdea0b  setb al                   ; carry of addr+len only
0x80cdea52  mov  rax,[map+0x1d8]      ; map->pmap
0x80cdea65  mov  r13,[rax+0x58]       ; pmap->pm_stats.wired_count
0x80cdea69  shl  r13,0xe              ; * PAGE_SIZE
0x80cdea6d  add  r13,r14
0x80cdea70  and  r13,~0x3fff
0x80cdea77  call 806aae10             ; lim_cur(RLIMIT_MEMLOCK)
0x80cdea93  cmp  r13,r15 ; ja error
0x80cdea98  call 804d6e50             ; vm_map_wire(map,start,end,1)
```
11.4 `kern_mlock` additionally rejects `npages > vm_page_max_wired` and
`npages + vm_cnt.v_wire_count > vm_page_max_wired`. Both are absent. `PRIV_VM_MLOCK` (361) is the
ordinary mlock privilege in 11.4, so an unprivileged process that can raise its soft
`RLIMIT_MEMLOCK` (up to the hard limit) can wire the whole machine and trigger OOM/pageout
panics. No memory corruption: `vm_map_wire` still validates the range. (libkernel_web stub for
203 exists; the per‑number sandbox filter is unprobed.)

The page‑rounding `addr+len+0x3fff` can wrap (the `setb` only covers `addr+len`), but the
subsequent `end < start` test rejects every wrap that would produce a usable range; a wrap can
only *under*-wire, never over‑wire.

---

### H5 (informational) — `msync` error‑mapping deviations

`sys_msync` `0x80cde090` returns the raw `vm_map_sync` code for cases 0 and 5; 11.4 maps
`KERN_FAILURE` to `EIO`. `vm_map_sync` `0x804d78e0` also returns `KERN_INVALID_ARGUMENT` (4)
immediately whenever `MS_INVALIDATE` is set, so `msync(MS_INVALIDATE)` is `EBUSY`. Behavioural
only (the raw stub still classifies any non‑zero return as an error); the entry walk, object
ref/drop and `vm_object_page_clean` call (`0x8066bb30`) are the standard pattern.

---

### H6 (known, restated) — `batch_map` unbounded descriptor count

`n = uap[3]` (u32) is only sign‑checked (`0x80ce13e0`); each op‑4 descriptor allocates a 0x28 UMA
node before any dmem/authid gate. Memory‑exhaustion DoS only; commit still validates ranges and
protections. Same conclusion as `research/subagent_length_surfaces.md`.

---

## 4. Explicit negatives (with the check that makes them safe)

1. **`mmap`/`mmap2` cannot place a mapping at a kernel address.** `MAP_FIXED` path:
   `0x80cddd8d cmp addr,[map+0x20]` (min), `0x80cddd9d add addr,len` + carry, `0x80cdddad
   cmp [map+0x28]` (max). `vm_map_insert` `0x804d25e0` re‑checks
   `map->min ≤ addr && addr+len ≤ map->max` before any work. Non‑fixed allocation goes through
   `vm_map_find` `0x804d2b10`, whose Sony ASLR tables only choose addresses *inside* the map.
2. **No `MAP_ENTRY_IS_SUB_MAP` confusion from mmap flags.** The helper's internal flag bit `0x2`
   is `MAP_PRIVATE`-COW, not the entry eflag: `vm_map_insert1` `0x804cf760` maps internal flag
   bit1 to entry eflags `0xc` (`COW|NEEDS_COPY`) and clears it for `MAP_SHARED`/`MAP_ANON`
   (`param_8 & 0x1001`). The helper's `uVar4 = ... | 2` is that internal bit.
3. **`munmap`/`mprotect`/`madvise`/`msync` length arithmetic.** All use the 11.4
   `trunc_page(addr)`, `len + pageoff`, `round_page` pattern with `CARRY8` on the addition that
   matters; `munmap` additionally bounds against `map->min/max`. `mprotect`'s Sony
   `prot>>1 & 0x101 | prot & 0x3f7` transform cannot exceed `max_prot` because
   `vm_map_protect` rejects `prot & ~max_prot`; `max_prot` is at most `0x3f3` (no `EXEC`) for
   every user mapping, so this is also the W^X enforcement.
4. **`mincore` is own‑map only and cannot OOB kernel memory.** It reads its own
   `vm_map_entry`s and `vm_object`s, holds the map lock, drops it for `subyte`, and restarts on
   timestamp change (11.4 semantics). The `vec` index is `atop(addr − trunc_page(addr0))`; a
   too‑small user `vec` is the caller's own address‑space corruption. The PMAP path
   (`pmap_mincore` `0x80afb320` → `0x80dafe50`) returns a referenced/busied `vm_page` exactly as
   in 11.4 (`0x80db1860` = `vm_page_lookup`, `0x80db1ed0` = locked lookup).
5. **`shm_open`/`shm_unlink` name and lifetime are safe.** One 0x400 buffer, `copyinstr`
   bounded, prefix `strlcpy`; hash table mutex `0x83cb04e0` held across lookup/insert/remove and
   object refcount updates (`0x80a1c040`, `0x80a1c720`); fd close `0x80a1aee0` drops exactly the
   fd's ref (`0x80a1be10`); `shm_truncate` shrink removes PTEs (`0x8066bde0` options 0 →
   `0x80aef5e0`).
   The `arg0 == 1` sentinel creates an unnamed object and never dereferences a user pointer.
   The only deviation I looked for (a `foff >= shm_size` check, as in older FreeBSD) is absent
   in 11.4 as well (H1).
6. **`mmap_dmem` / `batch_map` dmem branch stay gated.** `0x80ce2a90` first requires
   `FUN_808114f0(td->td_ucred) == 0` and `FUN_80811260(cred) == 0`; the latter matches
   Sony authids against the list at `0x4800000000100004 + {0,13,14,15}` and
   `0x4800000000101010` (WebContent is in the denied class). `batch_map` op0 path B calls the
   same function, so it inherits the gate.
7. **Stats functions are gated or benign.** 611/613/618/642 require `cred[0x60]` bit‑62;
   615/733 use the self‑pid fast path but `0x80ce2210` `memset`s the whole 0xb0 output and only
   adds page counts, so no uninitialised leak; 671’s `arg0 = -1` bypass indexes only
   `proc[0x5c0] ∈ {0,1}` (H3).
8. **`free_stack` / `blockpool` shared callees.** `free_stack` still hits the object‑type gate in
   `0x8066bfe0`; `vm_map_madvise` uses the same function but with behaviours 4/5 and proper
   `pmap_advise`. `blockpool_*` share `vm_map_insert/find` (`0x804d25e0`/`0x804d2b10`) and the
   `DAT_82f98ac0` fmem accounting helpers `0x804cda80`/`0x804cdb50`; the accounting index there
   is either the constant `DAT_82f98c10` or 0, and the memtype index is `proc[0x5c0]`/`object[0x150]`
   (0 for normal objects, 0/10 for `proc[0x5c0]`), so no OOB. `blockpool_open`’s `proc[0x5d0]`
   index is clamped indirectly to 0..4 (`dmem_container` `0x805d6a20` rejects `≥5`).
9. **`mmap` name/“anon” path** (`0x80cdda..`, `FUN_80990200` = fault‑safe `fuword64`) walks a
   user linked list with `fuword64` and a `< 2^47` bound; it only feeds an `anon:%012lx` name and
   a range check, no kernel dereference.

---

## 5. Residual / not covered

* **`vm_map_find` ASLR tables** (`0x804d2b10`): a large Sony‑specific routine; I verified the
  bound and the map‑bounds re‑check but did not exhaustively prove every table entry. The only
  observable effect of a wrong choice would be a mapping placed in a different part of the
  *user* map (still inside `map->min/max`), so it cannot alias kernel memory.
* **`pmap` internals** (`0x80af…`, `0x80db…`): pv‑list and page‑queue lifetime was only checked
  as used by `mincore`/`shm truncate`; a full pmap audit was out of scope for this pass.
* **Concurrency** (VM map lock vs. `copyout`, shm range lock vs. fault) is analysed statically
  only; H2 is the only lock‑held‑across‑fault site I found, and it is gated.

### Suggested next static steps

1. Enumerate every reachable `fo_mmap` (`file->f_ops+0x68`) and check the character‑device
   `d_mmap` implementations for missing `foff`/`size` validation — that is the one place a user
   mapping can still be pointed at physical/device memory, and it is outside the syscall
   wrappers audited here.
2. If a cred bug ever sets `cred[0x60]` bit‑62 or the authid in `0x80811260`, H2 (map‑lock +
   copyout) and H3 (`proc[0x5c0]` array index) become live; H2 in particular is a deterministic
   lockup and H3 an OOB read of two u32 counters.
3. Re‑check `FUN_80ce2210` (`get_resident_fmem_count`) if any new writer of `vm_map_entry+0x14c`
   appears: the index is a signed `char` used as `buf[8 + idx*0x10]` with no bounds test; today
   only 0/1/10 can be stored.

**No commits, no source files modified; only this report and temporary build artifacts under
`/tmp/opencode/`.**
