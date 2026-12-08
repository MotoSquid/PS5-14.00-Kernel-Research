# Taint-style sink sweep of the 14.00 kernel — PS5 WebContent

**Status:** read-only static subagent report, 2026-12-06. No hardware, no console, no
commits/pushes/uploads. Only this file and `research/scratch/taint/*` were written.

**Target:** retail PS5 14.00 `dump/kernel_1400/kernel_1400.elf` (build `J03984597`,
Sep 9 2026). `TEXT_BASE 0xffffffff80210000`; `VA→file = VA − 0xffffffff80200000`
(text `0xffffffff80210000 @ +0x10000`). Sysent: `dump/sysent_1400.csv`.
Reachability graph: `dump/ghidra_out/syscall_reach_offline.csv` (depth ≤ 3, 624
syscalls). Stub set: `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js`
(326 numbers). Every load-bearing instruction below was re-read with capstone 5.

---

## Verdict

**No NEW deterministic kernel memory-corruption primitive was found on the
WebContent-reachable syscall surface.** The sweep reduced 429 raw “tainted sink”
hits to 47 direct-handler candidates; every one is now accounted for by an
exact bound, a credential gate, a privilege class, or an existing closure.
The highest-severity residual items are the already-known bit-62-gated family
(`budget_get` 570 and the VM-stats syscalls); they are **latent**, not live,
and they depend on a credential assumption that has never been measured on
this console. That gate is the single best next target (see §7).

This is a negative result for the *tainted-length/pointer* class; it does not
claim the whole 14.00 kernel is clean (device `fo_ioctl`, WebKit IPC and
concurrency remain separate lanes).

---

## 1. Method (data-driven, reproducible)

Helper scripts: `research/scratch/taint/{sweep.py,index_sweep.py}`.

1. **Corpus index.** Index every `.c` in `dump/decomp_1400` (3479),
   `dump/ghidra_out/syscalls` (464) and `dump/ghidra_out` (24) by function VA.
   All 799 functions reachable (≤3 calls) from the 624 decompiled syscall
   handlers have a decomp file — no gaps.
2. **Taint model (intra-procedural, field-insensitive).**
   * Source A: any expression that dereferences the syscall `uap` (`param_2`).
     Handlers are `(td, uap)`; args are `param_2[N]` (`long*`, 8-byte stride) or
     `*(T*)(param_2 + 2N)` (`u32*`, 4-byte stride).
   * Source B: the destination of `copyin`/`copyinstr`
     (`FUN_ffffffff80460eb0` / `...80461530`) when the user source is tainted.
   * Propagation: assignment fixpoint, including through
     `memcpy`/`bcopy` (`...80460ce0` / `...80461810`) when the source is tainted;
     struct bases are tainted as a whole (deliberately conservative).
3. **Sink table.** `copyin`, `copyinstr`, `copyout`, `bcopy`, `memcpy`,
   `bzero` (`FUN_80460c20(dst,len)`), `malloc` (`FUN_80e314c0`),
   `uma_zalloc` (`FUN_80644270`), `free` (`FUN_80e31770`), plus a separate
   pass for `base[idx]` and `*(T*)(base + off)` where `idx`/`off` is tainted.
4. **Ranking / verification.** For every sink the dangerous argument
   (length, size, pointer, index) is tested for taint and constant-ness,
   guarded by a `switch`/compare heuristic, then every survivor is read in the
   Ghidra C and the key compare/call is re-disassembled with capstone.
   Ghidra’s unsigned-compare rendering is unreliable (see §5.4), so the
   capstone check is mandatory.

### Query results (counts)

| Metric | Count |
|---|---:|
| sysent rows | 737 |
| syscalls with decompiled reachability | 624 |
| unique reachable functions | 799 |
| sink call sites found | 2196 |
| non-constant sink arguments | 989 |
| of those, dangerous arg tainted | 429 |
| **direct handlers** with ≥1 tainted variable sink | **47** |
| index/deref sites flagged (raw) | 4541 |
| index/deref “unguarded” by heuristic | 3393 (noisy — see §6) |
| handlers with tainted sink **and** `FUN_80810f20` (cred bit 62) | 11 |

Sink breakdown of the 989 non-constant args (`tainted`/`untainted`):
copyin 34/26, copyinstr 7/1, copyout 32/57, bcopy 29/34, memcpy 27/55,
bzero 22/25, malloc 86/80, uma_zalloc 7/79, free 185/203.

---

## 2. Ranked residual candidates (all triaged)

Reachability: **C** = confirmed open/reachable in WebContent (probe or
sandbox-confirmed), **S** = has a libkernel_web stub (number passes the filter
class), **P** = privileged/denied. Primitive is the *would-be* impact if the
named check were absent.

| # | Syscall | Handler | Sink | User input | Check that exists (verified) | Primitive if absent | Reach | Verdict / confidence |
|---:|---|---|---|---|---|---|---|---|
| 1 | 570 `budget_get` | `807aff20` | `auStack_180[idx*0x18]` write then `copyout(0x18*n)` | requested count (copyin s32) | BSS path `min(n,0xe)`; object path `n ≤ obj->count`; **only creator** `budget_create` 568 clamps `count < 0xf` at `807af5d4` | kernel **stack OOB write** (canary first) | S, gate `80810f20` | **latent, not live** (invariant `obj->count ≤ 14` holds). Prior audit H1; no new bug. Confidence high |
| 2 | 611/618/627/642 VM stats | `80c47490`/`80ce2640`/`806ab400`/`80ce3020` | count-then-fill heap arrays + copyout | object/thread count, user out len | whole handler behind `FUN_80810f20` (cred bit 62); 611/618/627 clamp copyout to bytes actually built | heap OOB write under count/fill race (non-deterministic) | S, gated | **gated + racy**; not deterministic. Confidence high on gate |
| 3 | 165 `sysarch` | `80683d10` | `copyout(pcb+0x200, user, len)` (cmd `0xb`/`0x84`) | 8/16-byte struct: user addr + u32 length | `len ≤ cpu_max_extended − 0x200` at `80683eae..b8` | OOB kernel read (FPU/xsave leak) | S | **no bug**: bound is exactly the closed `set_fpcontext`/`sigreturn` bound. New surface, clean. Confidence high |
| 4 | 379 `mtypeprotect` | `80ce12d0` | `obj+0x168+slot*0xc` write; `DAT_81b0530c[type-0xb]` | memory type (u32), prot | `FUN_805cbcf0(type)` = `type < 0x15`; `FUN_80bb6220` returns slot ∈ {0,1,2}; array index only for type 0xb..0x14 | OOB write / type confusion | S | **no bug**: slot array is exactly 3×0xc and index is clamped by the helper. New surface, clean. Confidence high |
| 5 | 602 `randomized_path` | `80c471b0` | `bcopy(proc+0xa38 ↔ local_238[256], n)`; `copyout(local_238, user, n)` | stored path length `proc+0x5c8` | `n` is only ever set by `copyinstr(...,0x100)` (≤0xff) in this handler; other writer is init `-1` (`8074b8f0`). Both copies bounded by 0x100/0x80 | stack OOB read/write | **C** (probe1) | **no bug.** Confidence high |
| 6 | 636 `set_timezone_info` | `808c96d0` | `copyin(user, 0x83b55920, count<<4)` | count (u32) | `1 ≤ count ≤ 0x200` (`808c96f1..704`); buffer is exactly `0x2000` (`0x83b55920..0x83b57920`); also bit-62 gated | static-BSS OOB write | S, gated | **no bug**: exact fit. Confidence high |
| 7 | 488 `cpuset_setaffinity` | `80a4c640` | `malloc(setsize)` + `copyin(user, buf, setsize)` | setsize (u64) | `8 ≤ setsize ≤ 16` (`80a4c66e..676`) | heap/stack OOB | S (probe pending) | **no bug.** Confidence high |
| 8 | 563–567, 625/626 `opmc_*` | `8080afd0`…`8080ccd0` | PMU MSR write / counter array at `obj+0x190+idx*8` | pid, counter index (u32) | index ∈ 0..5 or `0xffffffff`; `pid==0` selects self and is **ungated** | not memory corruption (MSR 0xC0010230+2i only) | S | **capability question, no memory bug.** New surface. Confidence medium |
| 9 | 649/659/660 loader variants | `805557d0`/`80553f70`/`80554440` | fixed 8-byte copyout / module list | object id, size word | size word must equal `0x160`; list copyout `min(copied, user_count)*4`; gated variants are 535/536/604 | info leak at worst | S, expected gated by authid | **no memory bug.** Confidence medium |
| 10 | 79 `getgroups` | `804b0b40` | `copyout(cred+0x118, user, ngroups*4)` | gidsetsize | `gidsetsize < ngroups → EINVAL`; else copies exactly `ngroups*4` | OOB write if clamp wrong | C-class | **no bug** (returns EINVAL rather than truncating). Confidence high |

Everything else in the 47 direct-handler list is privileged (`mount`,
`unmount`, `execve`, `setgroups`, `utrace`, `kenv`), dead (`mdbg_service`),
already closed, or a fixed-size copy (`getlogin`, `getpeername`,
`getsockname`, `uuidgen`, `getcwd`, `thr_get_name`, `get_authinfo`).

---

## 3. Instruction evidence for the closest candidates

### 3.1 `sysarch` 165, cmd `AMD64_GET_XFPUSTATE` (0xb) / 0x84 — bounded
```
80683e28  mov  eax,[rbp-0x4c]        ; struct field0 -> user address
80683e2b  mov  ecx,[rbp-0x48]        ; struct field1 -> length (s32)
80683e2e  mov  [rbp-0x60],rax
80683e32  mov  [rbp-0x58],ecx
...
80683eaa  movsxd rax,[rbp-0x58]
80683eae  add  rcx,-0x200            ; cpu_max_extended - 0x200
80683eb5  cmp  rcx,rax
80683eb8  jb   error                 ; reject len > cpu_max_extended-0x200
80683ece  mov  rsi,[rbp-0x60]        ; user dst (cmd 0x84 gives full 64-bit)
80683ed2  movsxd rdx,[rbp-0x58]      ; len
80683ed6  lea  rdi,[rax+0x200]       ; pcb save area
80683edd  jmp  copyout
```
`cpu_max_extended` = `DAT_ffffffff83dce4f8`; the same global bounds the
`set_fpcontext` `alloca` and `sigreturn` copyin, which are already closed in
`subagent_vfs_ipc_hunt.md` §6.9. The source end is `pcb+0x200+len ≤
pcb+cpu_max_extended`. **PROVEN bound; INFERRED (standard FreeBSD, and the
closed path relies on it) that `pcb_save` is `cpu_max_extended` bytes.**

### 3.2 `mtypeprotect` 379 — user type index cannot escape a 3-slot array
```
80ce130a  mov  r15d,[rsi+0x10]       ; uap->type
80ce131b  call 805cbcf0              ; bool: type < 0x15
80ce1320  test eax,eax
80ce1322  je   EINVAL
80ce133b  test edx,0xfc08            ; (Sony path) prot bits
80ce1364  call 804d5520(map,start,end,type,prot)
```
`FUN_80bb6220` (called from `804d5520`) scans three fixed slots at
`obj+0x168`, `+0x174`, `+0x180`, returns `0/1/2`, and `804d5520` indexes
`DAT_ffffffff81b0530c[(type-0xb)*4]` only after `type-0xb < 10` at
`80bb6c40`. **PROVEN: no OOB / type confusion.**

### 3.3 `randomized_path` 602 — stack copies are capped at 0x100
`iVar3 = copyinstr(user, local_138[256], 0x100, &local_238[0])`; only
`iVar3 > 0` is stored to `proc+0x5c8`. `bcopy(proc+0xa38, local_238, n)` and
`copyout(local_238, user, min(rnd-1, n))` both use `n ≤ 0xff`. Grep of the
whole decomp corpus shows exactly two writers of `proc+0x5c8`: this handler
(`80c471b0:49`) and the init `-1` (`8074b8f0:54`). **PROVEN.**

### 3.4 `set_timezone_info` 636 — exact-size static buffer (and a Ghidra trap)
Ghidra printed `if (0xfffffdff < count - 0x201U)`, which reads like a
gigantic range. The actual code is:
```
808c96f1  mov  ecx,0xfffffdff
808c96f6  add  ecx,[rbx+8]           ; count - 0x201
808c96fe  cmp  ecx,0xfffffe00
808c9704  jb   error                 ; count ∈ [1,0x200]
808c971c  mov  r15d,[rbx+8]
808c9735  shl  r15,4                 ; count*16 ≤ 0x2000
808c9748  mov  rdx,r15
808c974b  call copyin(...,0x83b55920,rdx)
```
`0x83b57920 − 0x83b55920 = 0x2000`, i.e. the destination is exactly the
`count<<4` maximum. **PROVEN no overflow** (and the handler is bit-62 gated).

### 3.5 `cpuset_setaffinity` 488 — setsize `8..16`
```
80a4c66a  mov  rdi,[r15+0x18]        ; uap->setsize
80a4c66e  lea  rcx,[rdi-0x11]
80a4c672  cmp  rcx,-9
80a4c676  jb   EINVAL                ; 8 <= setsize <= 16
80a4c68b  call malloc(setsize)
80a4c6bb  call copyin(user,buf,setsize)
```
**PROVEN.** This closes the previously “probe pending” item without hardware.

---

## 4. Explicit exclusions (named check / prior closure)

Kept out of the candidate table because a specific check or prior audit
closes them:

* **shm_open/shm_unlink 482/483, ksem_open/unlink 405/406/441** — `0x400 −
  strlen(pr_path)` underflow, unreachable: `cred+0x30` is always `prison0`
  with path `"/"`. `subagent_shm_prefix_reachability.md` (PROVEN).
* **AIO 315/661-671, 726/727** — lifetime/completion closure
  (`subagent_aio_*`). `aio_suspend` iov count is `< 0x401`.
* **EVFILT / kqueue / kevent 362/363/141** — `subagent_kqueue_*`,
  `subagent_evfilt_*`.
* **socket options 105/118, bind/connect/get*name 98/104/31/32** —
  `sa_len` overridden with the copy size, `min(namelen, sa_len)` clamp;
  `subagent_socket_surface_audit.md` §4.4-4.6 (PROVEN).
* **ioctl 54** — `IOCPARM_LEN = (cmd>>16)&0x1fff ≤ 0x1fff`; stack buffer is
  0x80 for `len ≤ 0x80`, else `malloc(len)`. Device backends are covered by
  `subagent_{devfs_ioctl,dmem_ioctl,gc_audit,zlib_dma_lifetime,device_gates}`.
* **`__sysctl` 202** — `namelen ∈ [2,24]`, `copyin(namelen*4)` into a 0x60
  frame (exactly 24*4). `subagent_sysctl_tree.md`.
* **`thr_new` 455** — `size ≤ 0x68`, zeroed 0x68 then `copyin(size)`.
* **`sigreturn`/`setcontext`/`swapcontext` 417/422/423, `thr_*_ucontext`
  632-635** — user trapframe, fixed 0x500/0xc00 copies; `xfp` length uses the
  same `cpu_max_extended` bound. Mission closure + §6.9.
* **`regmgr_call` 532** — kernel returns `EPERM` (probe38); copy lengths are
  internal.
* **`jitshm_create/alias` 533/534** — `EPERM` (probe4).
* **`budget_*` 568-571/609/610/650, `apr_*` 700-704, `acinfo_*` 718-720,
  `workspace_ctrl` 722** — cred bit 62 / authid / devkit gates
  (`subagent_remaining_syscalls.md`).
* **`dl_get_list/info/metadata` 535/536/604** — authid allow-list; the
  unbounded `copyout`/`0x300 panic` are behind it.
* **`ipmimgr_call` 622** — wrapper `len ≤ 0x40`; backends audited.
* **`mmap2`/`batch_map`/`rdup`/`free_stack`/`blockpool`** — mission closures.
* **`getpagingstats*`, `get_cpu_usage_all`, `get_bio_usage_all`** — bit 62.
* **`getlogin` 49** — clamps to `0x21`, copies `copied+1 ≤ 0x21` from a 0x30
  buffer.
* **`uuidgen` 392** — count `1..0x800`, `malloc(count*16)`/`copyout` same.
* **`getgroups` 79** — `gidsetsize < ngroups → EINVAL`.
* **`getsockopt` 118 core** — `copyout(&local_5c, user, min(4,optlen))`, 4-byte
  source; no uninit padding leak here.
* **`kenv` 390** — every command requires `priv_check` (`0x78/0x79/0x2a4`).

---

## 5. PROVEN vs INFERRED

**PROVEN (capstone-verified in this pass):**
* `sysarch` xsave length bound `len ≤ cpu_max_extended−0x200`.
* `mtypeprotect` type `< 0x15`, slot index ∈ {0,1,2}, table index only for
  type 0xb..0x14.
* `randomized_path` stack length is the `copyinstr(...,0x100)` result; only
  writers of `proc+0x5c8` are this handler and init `-1`.
* `set_timezone_info` count range `[1,0x200]` and exact 0x2000 destination.
* `cpuset_setaffinity` setsize `[8,16]`.
* `budget_get` BSS clamp `min(n,0xe)`; `budget_create` `count < 0xf`.
* `FUN_80810f20 == ((cred[0x60] >> 62) & 1)`.
* 799/799 reachable functions have decomp; sink counts above are exact.

**INFERRED (not proven here):**
* `pcb_save` is exactly `cpu_max_extended` bytes (from the closed
  `set_fpcontext`/`sigreturn` path, not re-derived from the pmap/pcb
  allocator).
* `cred+0x60` bit 62 is clear for WebContent. No probe has measured it; it is
  inferred from the authid/process-role split and from the fact that
  `dlsym`/`dl_get_list` (same gate family) are denied on hardware.
* The count-then-fill VM-stats handlers are only racy, not otherwise
  corruptible; I did not exhaustively model their interleavings.

---

## 6. Limitations

* The taint model is field-insensitive and propagates through allocator
  pointers, so the 4541 index/deref hits (3393 “unguarded”) are mostly false
  positives (e.g. `uma_zalloc` internals, `thread`/`proc` walks). They were
  used for triage, not as conclusions. The 47-handler list, which requires the
  *dangerous argument itself* to be tainted, is the reliable output.
* Reachability is the offline Ghidra BFS at depth 3. A user value passed
  through 4+ wrappers would be missed; the 799 functions are the depth-3
  closure of all 624 decompiled handlers.
* Ghidra’s unsigned-compare rendering is wrong often enough that every
  `jb/jae` bound was re-read in capstone (see §3.4).
* No concurrency/TOCTOU modelling beyond noting count-then-fill windows.

---

## 7. Single best next step

**Safe oracle for the bit-62 gate, then (only if it fires) a full audit of the
gated set.**

The sweep’s only live uncertainty is the credential assumption: 11 handlers
with variable sinks reference `FUN_80810f20` (for the whole handler or for a
specific subcommand), and the highest-severity ones
(`budget_get` 570 stack write, `get_paging_stats_of_all_objects` 618 /
`get_cpu_usage_all` 627 count-then-fill, `dl_get_metadata` 604 copyout) become
reachable if that bit is set.

* **Oracle (non-destructive, one syscall):** `budget_get` (570) with
  `id = 0xfffffffe (-2)`, `buf = 0x150 RW`, `&count = 14`. `0x4e (ENOTSUP)`
  ⇒ bit 62 clear (expected; syscall surface then has no tainted-length path
  left). Return `0` + 14×0x18 bytes of the static table ⇒ bit 62 set, and the
  gated set must be audited as a live surface. This is `P1` from
  `subagent_remaining_syscalls.md` and is safe because the BSS path only
  reads a static table.
* **Static companion (no hardware):** enumerate every writer of the cred
  capability word (`cred+0x60`) and the authid at `cred+0x58` on the
  WebContent spawn path (`crcopy`/cred-install), to prove whether any
  unprivileged path (`setuid` 23 / `seteuid` 183 / `setresuid`) can set
  bit 62. If none exists, the gated family is permanently dead and the syscall
  lane is exhausted for this bug class; the next productive lane is the WebKit
  IPC decode (where APNG/Canvas bugs already live), not more kernel syscalls.
