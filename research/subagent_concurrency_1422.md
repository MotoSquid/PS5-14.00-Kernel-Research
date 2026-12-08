# Concurrency / type-confusion audit of the PS5 14.22 kernel — WebContent surface

**Status:** read-only static subagent pass, 2026-12-06. No hardware, no console, no
commits/pushes/uploads. Only this report was written (scratch analysis files were removed).

**Target:** retail PS5 14.22 `dump/kernel.elf` (build `J04018345`, Oct 27 2026, md5
`d68c45f39851741129afefe4bae15189`; byte-identical to `dump/kernel_1422.elf`), cross-checked
against 14.00 `dump/kernel_1400/kernel_1400.elf` (`J03984597`, md5
`6b988775455a79e1a23c60da7676b134`). Addresses are unslid VAs; for 14.22
`VA→file = VA − 0xffffffff80200000`.

**Inputs:** `dump/sysent_1400.csv`, `dump/tmp_diff/sysent_oct.csv` (14.22 sysent),
`document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` (326 syscalls),
`dump/ghidra_out/` and `dump/decomp_1400/` as hints, `dump/tmp_diff/vt_matches.txt`
(14.00→14.22 address map), capstone 5.0.7 for every load-bearing instruction.

**Prior work read and not re-claimed:** `subagent_taint_sweep.md`, `subagent_double_fetch.md`,
`subagent_uaf_scan.md`, `subagent_uaf_vm_aio.md`, `subagent_uaf_network.md`,
`subagent_uaf_sony_tables.md`, `subagent_uaf_field_frees.md`, `subagent_free_reclaim_anomaly.md`,
`subagent_1400_diff_deltas.md`, `subagent_diff_bughunt.md`, `subagent_post1400_advisories.md`,
`subagent_aio_osem_deep.md`, `subagent_deterministic_uaf.md`, `subagent_kqueue_scm.md`,
`subagent_socket_surface_audit.md`, `subagent_vm_mmap.md`.

---

## Verdict

**No NEW credible concurrency/type-confusion bug was found on the 14.22 WebContent-reachable
syscall surface.** Every candidate that the class predicts is either (a) serialised by an
exclusive lock that prior audits did not name, (b) type-checked at the only user-controlled
tag, or (c) gated for uid-1 WebContent. The one *unconfirmed* lead that would exactly match
the private 14.22 kernel-memory dump — the Nov-2026 largepage-shm prefault bug
(CVE-2026-127744 / FreeBSD-SA-26:90) — does **not** have its feature fingerprints in this
image and is not credible enough to justify a hardware probe. It is recorded as a
**HYPOTHESIS**, not a finding.

This is a negative result for the *race / stale-reference / user-tag type-confusion* class.
It does not re-open any of the closed lanes (tainted lengths, device ioctl, EVFILT −15,
AIO ABA).

---

## 0. Method and scale

1. **Reachable set, built on 14.22 itself** (not the 14.00 graph):
   * 326 libkernel_web syscall numbers → 322 distinct 14.22 handler entries
     (`sysent_oct.csv`);
   * a fresh capstone direct-call graph over all 26,323 Ghidra function entries
     (`funcs_oct.txt`; size = distance to next entry) gives **2,911 functions** within
     depth 6 of the WebContent roots.
2. **Helper map** from `vt_matches.txt` (exact instruction matches), used to name the 14.22
   sinks:
   | helper | 14.00 | 14.22 |
   |---|---|---|
   | `free` | `80e31770` | `80e34e80` |
   | `malloc` | `80e314c0` | `80e34bd0` |
   | `uma_zalloc/zfree` | `80644270`/`80644ab0` | `806446e0`/`80644f20` |
   | `copyin`/`copyinstr`/`copyout` | `80460eb0`/`80461530`/`80460e00` | same |
   | `bcopy`/`memcpy`/`bzero` | `80461810`/`80460ce0`/`80460c20` | same |
   | `mtx_lock`/`mtx_unlock` | `806cf300`/`806cf8a0` | `806cf8d0`/`806cfe70` |
   | `fdrop` | `80937700` | `80939110` |
   | `msleep` | `80e2ebe0` | `80e322f0` |
   | rw **write** lock/unlock | `809e30f0`/`809e38f0` | `809e4af0`/`809e52f0` |
   | rw **read** lock/unlock | — | `809e5500`/`809e5b10` |
3. **Pattern scans over the reachable set** (14.22):
   * functions containing an unlock and a later `free`/`fdrop`/`msleep`/`copyin`/`copyout`
     (≈120 hits) — triaged by hand;
   * all 52 reachable call sites of the Sony handle-table (`idt`) lookup/insert helpers —
     every one passes an immediate type; no wildcard `0xffffffff`;
   * all `evf_*`/`osem_*`/`ktimer_*`/`namedobj_*` handlers read instruction-by-instruction
     (handler re-typed in 14.22; same logic as 14.00);
   * 14.00↔14.22 cross-check of every candidate: all are structurally identical, so any
     finding/negative is a long-standing property, not a 14.22 delta (consistent with the
     scene note that the private bug is present through 14.23 and patched only by 14.40).
4. **No inference from `uap` alone:** the syscall argument block is kernel memory
   (`subagent_double_fetch.md` §0.2), so all user-controlled state is taken through
   `copyin`/`fuword`; the concurrency analysis therefore tracks kernel objects, not `uap`
   re-reads.

---

## 1. Ranked table (what was examined)

`Conf` is in the *mechanism*, not in exploitability. `R/W` = whether the renderer's userland
arbitrary R/W materially helps win the bug.

| # | Candidate (14.22 handler VA) | Mechanism the class predicts | Sink if broken | Reach | Conf | R/W? | Verdict |
|---:|---|---|---|---|---|---|---|
| 1 | largepage `shm_open` + prefault (`80a1ce60` → alloc `80a1c9f0`) | freed physical page left mapped when a largepage shm object is unmapped | stale user PTE → freed page reclaim = kernel R/W | 482/75/477 stubbed | **HYPOTHESIS** (feature fingerprints absent) | no | **not credible**; no probe (see §5) |
| 2 | `listen` on `SS_ISDISCONNECTED` (`807397c0`, check `80711250`) | state confusion; accept-queue vs data-buffer re-type on 14.x | none on this 11.x-layout socket | 106 stubbed | **PROVEN** missing bit `0x80`; **PROVEN** no queue re-init | no | state confusion only; sink absent |
| 3 | `netgetsockinfo` (`80aa65d0`) | list entry freed after per-entry unlock, `next` read from freed node | fake next → lock/write at controlled VA | 102 stubbed (flags=0 ungated) | **PROVEN** read-after-unlock; **PROVEN** global list wlock held | yes | **safe** (global wlock) |
| 4 | `evf_*`/`osem_*` name registry (`80ba4820`, `80ddb760`, `80e42740`) | lost-update on refcount under a shared lock → premature free/reclaim type confusion | `evf_set`/`wait` on reclaimed 126-byte chunk | 538–556 stubbed | **PROVEN** registry uses exclusive wlock; **PROVEN** type compare | yes | **safe** |
| 5 | `evf`/`osem` idt handles (`805a2ad0`, `805a2e90`) | user handle / 3-bit generation selects wrong type | cross-family object confusion | same | **PROVEN** idt type checked; subtype cannot collide | yes | **safe** (same-family alias only) |
| 6 | `ktimer_*` (`808c9a30`, `808ca470`, `808ca460`) | delete/settime race frees object under in-flight callback; clockid selects ops pointer | ops function pointer / refcount object | 235–239 stubbed | **PROVEN** clockid 0..4 + CFI; **PROVEN** deleting bit + drain | yes | **safe** |
| 7 | `setsockopt`/`ip6_ctloutput` (`80840130`) | `copyin` while holding `INP_WLOCK`; buffer mutated after validation | kernel stack / mbuf | 105 confirmed | **PROVEN** wlock held; exact 0x800 frame | yes (window only) | **no corruption**; DoS window at worst |
| 8 | `thr_*_ucontext` (`80641c80`,`80641eb0`,`80641f90`) | sibling thread freed between `tdfind` and use → re-typed thread | thread field writes | 632–634 stubbed; 635 ENOSYS | **PROVEN** pid match + proc lock; `tdfind` invariant | yes | **safe** (FreeBSD `tdfind` contract) |
| 9 | `free`+unlock scan (≈120 reachable funcs) | free under one lock, use after dropping it | varies | many | **PROVEN** no free-then-use across a lock gap in reachable set | — | **safe** (teardown/error paths only) |
| 10 | `blockpool_batch` op tag (`80bb...`) | user op selects helper | — | needs type-0x0b map (`mmap_dmem`, authid) | prior work | no | gated |

---

## 2. Per-candidate evidence (14.22 instruction level)

### 2.1 `netgetsockinfo` — the list walk is safe because the *global* lock is a write lock

This was the most promising "unlock then read `next`" shape in the whole reachable set.
Core `0xffffffff80aa65d0` walks three global socket lists:

```
80aa66f6  lea  rdi,[rip+0x338c6ab]      ; global list lock
80aa6701  call 0xffffffff809e4af0       ; *** rw_wlock ***
80aa6706  mov  rbx,[rip+0x338c763]      ; list head
...
80aa676f  lea  r15,[rbx+0x180]          ; per-entry lock
80aa6785  call 0xffffffff809e5500       ; rw_rlock(entry)
80aa678a  mov  rsi,[rbx+0x58]           ; so/owner pointer
...
80aa6751  call 0xffffffff80aa7000       ; record builder (copyout under entry lock)
80aa6761  call 0xffffffff809e5b10       ; rw_runlock(entry)
80aa6766  mov  rbx,[rbx+0x20]           ; *** next read AFTER entry unlock ***
...
80aa67cf  call 0xffffffff809e52f0       ; rw_wunlock(global)
```

The `mov rbx,[rbx+0x20]` after the per-entry unlock is a genuine read-after-unlock, but the
**global list write lock acquired at `80aa6701` is held across the entire walk** until
`80aa67cf`. Any unlink/free must take that same write lock (the removal sites in the same
module do), so the node cannot be freed inside the window. This closes the shape. It also
explains why the 14.00 version of the identical walk (0x80aa4f40: lock `809e30f0` at
`80aa5070`, next at `80aa50d6`, unlock `809e38f0` at `80aa513f`) has never produced a
reclaim.

Note the builder does `copyout` while holding the per-entry read lock; that can sleep, but
the global write lock is *also* held, so this is only a latency/DoS property.

### 2.2 `evf_*` / `osem_*` — the shared name registry is an **exclusive** lock, and the type is checked twice

* Lookup `0xffffffff80ba4820(name, type, &obj)`:
  ```
  80ba4842  call 0xffffffff809e4af0     ; exclusive rw_wlock on registry
  ...
  80ba48a9  cmp  dword [r13+0x20], r12d ; name hash compare
  80ba48af  cmp  word  [r13+0x24], r14w ; *** type compare (0x110 / 0x120) ***
  80ba48b6  mov  rdi,[r13+0x18]
  80ba48bd  call 0xffffffff804736b0     ; strcmp
  ```
  On success it returns **with the lock held**; the caller increments the object refcount
  and then calls `0xffffffff80ba42e0` (which tail-jumps to the write unlock `809e52f0`).
* `evf_open` (`80ddb760`): `inc dword [obj+0x50]` at `80ddb7ef`; idt type `0x110` at
  `80ddb7e0`.
* `osem_open` (`80e42740`): `inc dword [obj+0x54]` at `80e427cf`; idt type `0x120` at
  `80e427c0`.
* `evf_close` (`80ddb8c0`): `dec dword [rbx+0x50]` at `80ddb93c` — under the *same*
  `80ba42c0` (wlock) / `80ba42e0` (wunlock) pair.
* `evf_create`/`osem_create` allocate 0x58 / 0x60 bytes — both land in the same 126-byte
  malloc class — but the registry type word and the idt type keep them apart even after a
  same-size reclaim.
* Cross-family open by name is therefore impossible: `osem_open(evf_name)` fails the
  `word [node+0x24] == 0x120` compare before returning the object.

The only residual is the known 3-bit-generation **same-family** stale-handle alias
(`subagent_sony_syscall_audit.md` rank 2); it cannot cross the type wall.

### 2.3 `ktimer_*` — clockid is bounded, the ops pointer is CFI-checked, and the delete/
### settime race is serialised by the object mutex

* `ktimer_create` `0xffffffff808c9a30`:
  ```
  808c9aaf  cmp  r8, 4                 ; clockid <= 4
  808c9ac4  cmp  qword [rdi+rax*8], 0  ; ops table 0xffffffff83b55830, stride 0x28
  808c9d8a  mov  dword [r12+0xa8], eax ; obj->clockid = user clockid (0..4)
  ```
* `ktimer_settime` `0xffffffff808ca470`:
  ```
  808ca4fb  cmp  r13, 3 ; jl fail       ; id 3..0x1f
  808ca512  cmp  r13d,0x20 ; setae fail
  808ca53c  call 0xffffffff806cf8d0     ; lock obj+0x18
  808ca541  test byte [r13+0x98],1 ; jne fail   ; deleting bit
  808ca55c  call 0xffffffff806cfe70     ; drop ctx lock, keep obj lock
  808ca561  inc  dword [r13+0x9c]       ; in-flight ref, under obj lock
  808ca58d  cmp  rax,0xf ; ja CFI-fail  ; ops entry in CFI set
  808ca5a4  call r12                    ; clock ops
  808ca5a7  dec  dword [r13+0x9c]
  808ca5c7  call 0xffffffff80e329b0     ; free only if ref==0 and flag 2
  ```
* `ktimer_delete` `0xffffffff808ca280`: takes ctx + obj lock, sets deleting bit
  (`808ca316`), then the `msleep` drain loop `808ca330–808ca360` waits for `+0x9c == 0`
  before the destructor (`808ca3a7`) and `uma_zfree` (`808ca40a`).

A settime cannot slip past the deleting bit (it checks it under the obj lock), and a delete
cannot pass the drain until the in-flight ref hits zero. No stale callback.

### 2.4 `listen` on a disconnected socket (CVE-2026-127762) — check is missing, sink is not

```
80711250  test byte [rdi+0x10], 0x0e   ; SS_CONNECTED|CONNECTING|DISCONNECTING
8071125a  mov  eax, 0x16               ; EINVAL
8071125f  cmove eax, ecx               ; bit 0x80 (SS_ISDISCONNECTED) not tested
80711263  ret
80711270  ... mov [rdi+0x70], ecx      ; so_qlimit
80711289  or  byte [rdi+0x8], 2        ; SO_ACCEPTCONN
```

This is exactly the pre-fix `solisten_proto_check`/`solisten_proto` pair, and it is identical
in 14.00 (`80710c80`/`80710ca0`) and 14.22. But this socket layout is the FreeBSD-11 one:
`so_comp` +0x48, `so_list` +0x58, `so_qlimit` +0x70, `so_timeo` +0x74 — no union with
`so_rcv`/`so_snd`, and `solisten_proto` performs **no accept-queue re-initialisation**. The
14.x sink in SA-26:102 (re-typing the receive buffer as a connection queue) therefore does
not exist here. On this image the outcome is a state confusion (`listen` on a disconnected
TCP socket returns 0) only. It is not an arbitrary write.

### 2.5 `setsockopt` / `ip6_ctloutput` — lock is held across the copy, not dropped

`sys_setsockopt` 14.22 `0xffffffff8073bb50` → `sosetopt` `0xffffffff80714130` →
`ip6_ctloutput` `0xffffffff80840130`:

```
808401c1  lea  r14,[rbx+0x180]
808401cf  call 0xffffffff809e4af0      ; INP_WLOCK (exclusive)
808403a5  call 0xffffffff809e5500      ; (read-lock arm for get)
8084040a  call 0xffffffff807140b0      ; sooptcopyin(..., rbp-0x830, 0x800)
8084033a  call 0xffffffff809e52f0      ; unlock
```

The 0x800-byte destination at `rbp-0x830` ends exactly at the canary slot `rbp-0x30`; the
copy is bounded by the per-option `minlen` (prior `subagent_socket_surface_audit.md` §4.3).
There is no check/use split: the same buffer is used while the INP write lock is held. The
only property a userland R/W primitive can exploit is *duration*: unmapping the source page
forces a fault while the sleep mutex is held. That is a DoS/latency window, not corruption.

### 2.6 `thr_*_ucontext` — sibling-thread target is bounded to the caller's own pid

`thr_suspend_ucontext` `0xffffffff80641c80` and `thr_get_ucontext` `0xffffffff80641f90`
call `0xffffffff80dbd740(tid, curproc->p_pid)`:

```
80dbd790  cmp dword [rax+0x9c], r14d      ; target td_tid == user tid
80dbd7aa  mov rdi,[rax+8]                 ; target td_proc
80dbd7b3  cmp dword [rdi+0xbc], ebx       ; target p_pid == caller p_pid
80dbd7c8  call 0xffffffff806cf8d0         ; lock target proc+0x148
```

`tdfind` returns with the process lock held, so the `struct thread` cannot be reaped between
the lookup and the `thread_lock`/state checks; the caller releases it at `80641d5f` /
`80642058`. `thr_set_ucontext` 635 is `mov eax,0x4e; ret` (ENOSYS) at `0xffffffff806421e0`.
No cross-process thread pointer and no stale thread use was found.

### 2.7 Handle-table (`idt`) type separation

All 52 reachable `idt` call sites were enumerated. Every lookup uses an immediate type:

* `evf` = `0x110` (`80ddb7e0`, `80ddb8df`, `80ddb36b`, …);
* `osem` = `0x120` (`80e427c0`, `80e428bf`, …);
* `namedobj` = `0x1000 | (u16)user_subtype` (`80ceee6d/0x80ceee73`), stored with
  `movzx r12d,r12w` (`80ceef26`);
* `AIO` = `0x160`; global `budget` = `0x2000`; `app` objects = `0x8010`; IPMI = `0x8001/4`.

No reachable site passes the wildcard `0xffffffff`. `namedobj`'s OR with `0x1000` means the
user-chosen subtype can never equal `0x110`, `0x120` or `0x160` (bit 12 is always set), so a
user tag cannot select another family's destructor/operation set. The exit teardown
`805a3250` dispatches on `type & 0x1000` / exact `0x110`/`0x120`, consistently.

### 2.8 Reachable `free`/unlock scan

The 14.22 graph produced ≈120 reachable functions that both unlock and later
free/drop/sleep/copy. Manually opened, they fall into five shapes, all previously known:
teardown (`exit`/`execve`/`kill`/`process_terminate`), error unwinding, a *different*
object than the one locked, the refcount-zero destructor (correctly under the object lock),
or the kqueue/AIO/EVFILT families already closed by prior reports. No new
"free under lock A, use after re-acquiring B" pair.

---

## 3. Explicitly eliminated this pass (with the reason)

| Surface | Why it cannot be the bug |
|---|---|
| `evf_*`/`osem_*` refcount | registry ops serialised by **exclusive** `809e4af0`/`809e52f0`; refcount inc/dec both under it |
| `evf`/`osem` cross-family type confusion | registry type word (`node+0x24`) and idt type (`entry+0x20`) both compared; namedobj subtype cannot collide |
| `ktimer` delete/settime | deleting bit + `+0x9c` drain under `obj+0x18` mutex; clockid 0..4 and CFI-checked ops |
| `netgetsockinfo` list walk | global list **write** lock held across per-entry unlock and the `next` load |
| `listen`/CVE-2026-127762 | missing `SS_ISDISCONNECTED` confirmed, but 11.x socket layout has no accept-queue/data-buffer union and the setter does no queue re-init |
| `setsockopt`/`IPV6_*` | INP write lock held across `sooptcopyin`; exact 0x800 frame; no user length reuse |
| `thr_suspend/resume/get_ucontext` | same-pid enforced by `tdfind` (tid + p_pid), proc lock held; `set_ucontext` ENOSYS |
| `sendmsg`/SCM_RIGHTS, `recvmsg` | prior closure (`subagent_scm_rights.md`, `subagent_kqueue_scm.md`); f_count cleanup present |
| `kqueue`/`kevent` stock filters | prior work; stock `EVFILT_TIMER` detach uses the full `_callout_stop_safe(..., drain=1)` (`8051f0b0` → `80dc3810`) |
| EVFILT −15 / AIO ABA | explicitly out of scope (closed / fixed 14.22) |
| `blockpool_*`, `mmap_dmem`, `dmem_container`, `set_vm_container` | authid / cap `0x2ad` gated for WebContent |
| `cffmgr_call` 732, `ipmimgr_call` 622, `get_authinfo` 587, `get_kernel_mem_statistics` 646 | cap `0x2b3` / authid allow-list / bit-62 |
| `set_uevt` 640 | handler is a 4-instruction `xor eax,eax; ret` stub (`80cb5740`) |
| `openintr` 716 | tail-jumps into `kern_openat`; no new object lifetime |

---

## 4. What the class does *not* produce on this image

* No reachable user-controlled **tag → union member / function pointer** selection: the only
  user tag is `namedobj`'s subtype, and it cannot leave the `0x1000` family; all other
  function-pointer tables (`ktimer` clock ops, fileops, `pr_usrreqs`, `kn_fop`) are selected
  by kernel-controlled fields with CFI checks.
* No reachable **refcount-0 race** on a general-malloc object: the refcounted families
  (`evf`, `osem`, AIO, `sigio`, socket/file) all update under an exclusive lock or use
  `atomic` ops, and the ones that do not are already gated.
* No reachable **free-across-lock-gap** with a later dereference: the only read-after-unlock
  found (`netgetsockinfo`) is nested inside a longer-held global write lock.

---

## 5. The one unconfirmed lead (HYPOTHESIS — no probe recommended)

The private 14.22 exploit dumped kernel memory. The only item in the Nov-17 FreeBSD batch
(fixed before the 14.40 Nov-25 build) that produces **kernel R/W via freed physical memory**
is **CVE-2026-127744 / FreeBSD-SA-26:90** ("prefaulting on largepage mappings"). It is a
perfect behavioural match: a user mapping of a largepage shm object can retain base-page
PTEs after the object is freed, and the freed physical page can be reclaimed as kernel data
or page tables.

I tried to confirm the feature in this image:

* `shm_open` 482 (`0xffffffff80a1ce60`) accepts a Sony/modern flag mask `0x00300e03`
  (`test r14d,0xffcff1fc` at `80a1ce89`) and passes a boolean derived from
  `flags >= 0x200000` to the allocator (`cmp r14d,0x200000; setae cl` at `80a1cf6f`,
  call `80a1c9f0` at `80a1cf85`).
* But **the largepage-smm feature fingerprints are absent**: no `largepage`/`shmlp` strings,
  no `FIOSSHMLPGCNF`/`FIOGSHMLPGCNF` ioctl constants in the text (searched the encoded
  `_IOWR('s',…,struct shm_largepage_conf)` values), and the `0x200000` bit is most simply
  `O_CLOFORK` in this flag set. Without the config ioctl there is no way to set `psind`, so
  the FreeBSD largepage object cannot be created through this path.
* The 14.22 `vm_map_insert` (`0xffffffff804d28d0`) does test `cow & 0x3000`
  (`804d2a7a`) before its prefault/insert branches, which is suggestive of a split-boundary
  guard, but I could not map it to the SA-26:90 condition without the 14.40 image.

**Conclusion:** the lead is **HYPOTHESIS only**, and the feature-presence evidence points
*against* it. A safe, non-destructive oracle exists if someone wants to settle it in one
boot (no corruption):
`fd = shm_open((char*)1, O_RDWR|0x200000, 0)`; if it returns a valid fd, `ftruncate(fd,
2*1024*1024)`; record `errno` (`ENOTTY`/`EINVAL` ⇒ feature absent; `0` ⇒ investigate
further). Do **not** `mmap`+prefault+free on the retail console: that is the corruption
trigger. Given the fingerprint evidence, I do not recommend spending the boot.

---

## 6. PROVEN vs INFERRED vs HYPOTHESIS

**PROVEN (capstone-verified in this pass, 14.22):**
* `netgetsockinfo` per-entry unlock at `80aa6761` precedes the `next` load at `80aa6766`,
  but the global write lock `809e4af0` is held from `80aa6701` to `80aa67cf`.
* `evf`/`osem` registry lookup uses exclusive `809e4af0`, compares `node+0x24` to the type,
  and returns locked; open/close inc/dec under the same lock.
* `ktimer` clockid `0..4`, ops table `0x83b55830` stride `0x28`, CFI check `rax <= 0xf`,
  deleting bit + `+0x9c` drain.
* `listen` check mask `0x0e` at `80711250`; setter only writes `so_qlimit` and
  `SO_ACCEPTCONN`.
* `ip6_ctloutput` holds `INP_WLOCK` across `sooptcopyin`.
* `thr_*_ucontext` enforce same-pid via `tdfind` (`tid` + `p_pid`).
* all 52 reachable `idt` call sites use immediate types; no wildcard.
* 2911 reachable functions at depth 6 from 322 WebContent handlers (14.22).

**INFERRED:**
* `tdfind`'s proc-lock return is a sufficient lifetime guarantee (FreeBSD invariant; not
  re-derived from the thread-reaper code).
* The `netgetsockinfo` list-removal paths take the same global write lock (removal sites are
  in the same module and use the same lock word; I did not enumerate every caller).
* The 14.00 and 14.22 candidates are identical in logic (verified by `vt_matches` exact
  matches and spot disassembly, not by a whole-function semantic diff).

**HYPOTHESIS:**
* CVE-2026-127744 largepage-shm prefault is present. Feature fingerprints are absent; this
  is recorded only because it is the one Nov-17 item that would explain a kernel-memory
  dump.

---

## 7. Limitations

* The call graph is direct `call rel32` only; ops-table/`kn_fop`/callout dispatch is not in
  it. Prior reports cover those families separately, and the scans were supplemented with
  in-image xrefs for the Sony tables.
* No hardware was run, so sandbox syscall-policy reachability for the Sony numbers remains
  as prior work left it (evf/osem/ktimer pass on 14.10; `shm_open`/`madvise` have stubs).
* The private 14.22 exploit's exact bug is still unnamed. The 14.40 fix image is the single
  artifact that would settle it; without it, this report can only exclude the concurrency/
  type-confusion shapes on the WebContent surface, which it does.
