# Capability census — logical/authz lane, PS5 14.00 (WebContent, uid 1)

**Status:** static subagent report, 2026-12-07. Read-only; no hardware, no commits,
no uploads. Only this file was written.
**Target:** `dump/kernel_1400/kernel_1400.elf` (retail 14.00, build root `J03984597`,
Sep 9 2026), cross-checked against `dump/kernel.elf` (14.22, `J04018345`, Oct 27 2026)
only where the 14.00 bytes were ambiguous.
**Loads:** text `0xffffffff80210000` / file `0x10000` / size `0xce0000`;
RO `0xffffffff80ef0000` / file `0xcf0000` / size `0xda5000`;
RW `0xffffffff81c95000` / file `0x1a95000` / filesz `0x12dcc28`.
VA→file is segment-aware (`VA − seg.va + seg.off`); every address below was re-read
with Capstone 5 from those bytes. Ghidra names are **not** used as evidence.
**Caller model:** WebContent sandbox, uid 1, `is_in_sandbox=1`,
authid ∈ `0x4800000010000004 + {0,d,e,f}` or `0x4800000000001010` (probe169),
`cred+0x60` bit62 **assumed 0** (the one value this report cannot settle statically;
see §6).

Confidence: **[V]** verified in this pass from instruction bytes; **[P]** taken from a
prior report whose address/bytes I re-checked for consistency; **[H]** inference.

---

## 0. Verdict

**No WebContent-reachable command in any Sony multiplexor reaches a privileged sink
without the gate its sibling commands use.** The 14.00 authz surface is uniform, not
uneven. This is a clean negative for the "missing sandbox policy hook" class, with
seven near-misses that are all either (a) writes to the caller's *own* scalar state,
(b) data-driven ACLs, or (c) object-handle-gated, and none of which crosses a
privilege boundary.

Two structural facts drive the negative and are new to this report:

1. **The per-syscall "policy" is compile-time and global.** `sysent` lives in the
   read-only LOAD at `0xffffffff810aa830` (stride `0x30`, 735 rows), and the
   dispatcher calls a gate that reads a per-row flag word at `sysent+0x2c`
   (`0x805f849e → 0x80b0b190`). `+0x2c` is `1` for 509 rows and `4` for 226 rows;
   it is impossible for a process to patch (RO). There is no per-process syscall
   table to "forget a hook" in. Of the 239 rows whose handler is the
   `0xffffffff8076aa20` stub, 188 are already stopped by the `+0x2c=4` ENOSYS gate
   and 51 pass it and raise **SIGSYS** (`si_signo=0xc`, `si_code=0x10006`) and
   return `0x4e` — which is how the legacy ABI and the indirect-syscall entry are
   hard-blocked. `syscall(0)` / `__syscall` is one of those 51, so the classic
   "call a gated syscall through 0" trick is dead on this image.
2. **Every state-changing PSP operation is behind `priv_check_cred` or an exact-authid
   predicate that uid 1 fails.** `cap_check(td,cap)` is a two-instruction wrapper
   (`0x80d052d0`: `mov rdi,[rdi+0x140]; jmp 0x80d05120`) and `priv_check_cred`
   (`0x80d05120`) grants only when `cred+4` (cr_uid) `== 0`, or via its per-priv
   switch (the net-priv entries test bit62 at `0x80d051f8`). WebContent is uid 1.

The single value that would reopen a large part of the census is `cred+0x60` bit 62.
Every cap-gated row below is closed *conditional on bit62=0*; §6 names the one-call
oracle that settles it.

**14.22 cross-check.** The Oct 27 image (`dump/kernel.elf`) has the same three LOADs,
the same `sysent` flag distribution (`509×1 / 226×4` at `0xffffffff810aa950`), and
byte-identical bodies (only rip-relative displacements and call targets shifted) for
the four near-misses I re-checked: `set_chicken_switches` (`0x80c48090` →
`0x80c4a5a0`), the `netgetiflist` wrapper (`0x80738800` → `0x80738e90`), the
`regmgr_call` prologue (`0x80d15a70` → `0x80d181d0`), and `procctl`
(`0x80d08e90` → `0x80d0b5f0`). None of them is a 14.00-only artefact.

---

## 1. The three authorization layers (verified)

### 1.1 Dispatcher and the sysent flag gate

`0xffffffff805f7ff0` is `syscall(td, trapframe)`. It fetches the number/args through
`[proc+0xa08]+0xb0`, then dispatches:

```
805f80a1  mov  rax,[r15+0xa08]        ; r15 = proc
805f80af  mov  r12,[rax+0xb0]        ; fetch-args helper
805f80d6  call r12
...
805f85e0  mov  rax,[rbp-0x80]        ; sy = &sysent[n]
805f85e4  mov  r12,[rax+8]           ; sy_call
805f85ef  cmp  r13,0x3a5             ; CFI: sy_call inside the thunk table
805f8603  call r12                   ; handler(td, uap)
```

Immediately before the handler call (and again on the alternate path at
`0x805f8497`) it runs the sandbox/ENOSYS gate:

```
805f8497  mov  rsi,[rbp-0x80]        ; sy
805f849b  mov  rdi,rbx               ; td
805f849e  call 0xffffffff80b0b190
805f84a3  test eax,eax
805f84a5  je   0x805f8580            ; 0 -> continue to the handler
805f84ab  mov  r12d,eax              ; else return the gate's errno
```

`0xffffffff80b0b190` — **exact bytes and semantics [V]**:

```
80b0b190  8b4e2c            mov  ecx,[rsi+0x2c]   ; sysent[n].flags
80b0b193  31c0              xor  eax,eax
80b0b195  f6c101            test cl,1
80b0b198  750a              jne  80b0b1a4         ; bit0 -> allow (eax=0)
80b0b19a  b84e000000        mov  eax,0x4e         ; ENOSYS
80b0b19f  f6c106            test cl,6
80b0b1a2  7401              je   80b0b1a5         ; no bits 1/2 -> panic path
80b0b1a4  c3                ret                    ; deny with 0x4e
80b0b1a5  ...               ; print + ud2
```

So a row is either *allowed* (`+0x2c & 1`), *ENOSYS* (`+0x2c & 6`), or a deliberate
hard stop. Measured distribution over the 735 real rows [V]:

| `sysent+0x2c` | handler | rows | class |
|---|---:|---:|---|
| `1` | real | 458 | allowed |
| `4` | real | 38 | ENOSYS (`nlm_syscall nfssvc semsys msgsys shmsys`, `sem*`, `msg*`, `shm*`, `kmq_*`, `gssd_syscall`, `nnpfs`, `afs3`, `lkmnosys`×10, `compat7.*`) |
| `4` | `0x8076aa20` | 188 | ENOSYS at the gate (handler never runs) |
| `1` | `0x8076aa20` | 51 | SIGSYS (`syscall`, `__syscall`, `compat.creat`, `compat*.stat/mmap/sig*`, `compat6.pread/pwrite`, `compat4.*`) |

`0xffffffff8076aa20` [V]:

```
8076aa20 ...                          ; frame, canary
8076aa6f  mov dword [rbp-0x88],0xc     ; si_signo = SIGSYS
8076aa79  mov dword [rbp-0x80],0x10006 ; si_code
8076aa8f  call 0xffffffff80768e90      ; deliver the signal
8076aaac  mov eax,0x4e                 ; return ENOSYS
```

This is the mechanism behind the sysctl report's note that reading
`machdep.idps` from an unprivileged process is "SIGSYS by design": the handler
compares servable and re-enters the trap. It also means the *only* per-syscall
policy that exists is the compiled handler body.

`sysent` is RO (`0xffffffff810aa830` lies in the `R` LOAD `0x80ef0000+0xda5000`),
so neither the flags nor `sy_call` can be rewritten at runtime. Example row 23
(`setuid`) [V]: `narg=1, sy_call=0x80470228, +0x10=0xc8 (audit event), +0x28=1,
+0x2c=1`.

### 1.2 `cap_check` / `priv_check_cred`

```
80d052d0  push rbp; mov rbp,rsp
80d052d4  mov  rdi,[rdi+0x140]     ; td->td_ucred
80d052dc  jmp  0x80d05120
```

`0x80d05120` [V]: `call 0x80e13110` (a cred predicate) first; if it returns 0 it
falls into the privilege switch:

```
80d05185  lea  eax,[rbx-0x169]; cmp eax,1; ja ...
80d051cd  cmp  dword [r14+4],0     ; cred+4 = cr_uid
80d051d2  je   0x80d05210          ; uid 0 -> grant
80d051d8  ...  jump table on (priv-2), size 0x2b2
80d051f8  call 0xffffffff80810f20  ; one arm tests bit62
80d05207  cmp  ecx,1
80d0520a  jne  0x80d05138          ; bit62=0 -> fall through to deny
```

Consequence: for uid-1 WebContent every `cap_check(0x2a4/0x2a6/0x2a7/0x2aa/0x2ab/
0x2ad/0x2b3/…)` and every `priv_check_cred(cred,0x34/0x36/0x168/…)` is a deny
*unless* bit62 is set or the specific priv arm has an extra allowance. This is why
the whole cap-gated census in §2 is one runtime bit, not "which caps does the jail
hold".

### 1.3 Exact-authid predicates (WebContent is in the `80811260` set)

`0x80811260` returns 1 for `0x48000000100000{04,11,12,13}` and
`0x4800000000001010`; `0x808112a0` for `0x480000001000000f/14`; `0x80810f60` is
cap bit60; `0x80810f20` is cap bit62. I enumerated **every** call site of
`80811260`/`808112a0` in the image (20 sites, [V]) and read the branch on the
return value. Every site is a **deny** (or an ACL requirement), never a grant:

| site | function | behaviour when `80811260==1` |
|---|---|---|
| `0x80552de2` | `dynlib_load_prx` | forces the randomized jail root |
| `0x808fbd9c` | ipmimgr cmd 0 (server create) | `return 0x4e` |
| `0x80a1c2e4` / `0x80a1c60f` | `shm_open` / `shm_unlink` | enforces the `/SceWebCore/` prefix |
| `0x80b2b1a6` / `0x80b2b7c3` | `physhm_open` / `unlink` | same prefix check |
| `0x80a5e5f1` | `bt` d_open | `return 1` (EPERM) |
| `0x80ce2b3b` | `mmap_dmem` | log + EPERM |
| `0x805d9ab2` / `0x805dae9b` / `0x805db195` | dmem/cnt `d_mmap` / dmem open | "nonsecure WebCore process can't map DMEM" / EPERM |
| `0x806409e8`, `0x806a927d` | thr/priority-family helpers | deny (cap62 ∥ WC-set ∥ `808112d0`) |
| `0x80d16f87` | regmgr per-entry ACL | selects the WebCore ACL bits (see §3.4) |
| `0x80d4c0f7` | module loader | sets per-proc loader flags |
| `0x80ce2b3b` etc. | as above | — |

So the "WebCore authid" is used as a *restriction* selector everywhere. There is no
site where matching it opens a privileged sink. This directly answers the
"netgetsockinfo `0x10000` flag" family: that bypass worked because a *different*
predicate (`0x80e5f870`) was skipped behind a flag, not because `80811260` grants.

---

## 2. Multiplexor census

Legend: **gate** = the credential/policy test executed before the sink, with the
instruction address; **sink** = the most privileged thing any command in that switch
reaches. `[V]` verified here, `[P]` prior report (address re-read, body not re-audited
here). Rows are ordered by "does the switch have uneven coverage".

### 2.1 Syscall multiplexors

| # | surface | dispatch | commands | gate coverage | sink | verdict |
|---:|---|---|---|---|---|---|
| 1 | `netcontrol` 99 | `0x80738670` → `0x80cf40a0` (1919 B) [V] | cmd/arg/ptr/flags, many ops | **none at all** (0 gate calls in the whole 0x77f-byte body) [V] | per-socket/inpcb state, event notify | no gate by design; sinks are socket-object effects. Known `0x10000002` NULL write + notify UAF are closed; no privileged sink. |
| 2 | `netgetsockinfo` 102 | `0x80738790` → `0x80aa5950` → `0x80aa4f40` [P] | pid, buf, count, flags | foreign-pid records require `flags&1` **and** `0x80e5f870(cred)` (`0x80aa59fd`, `0x80aa5a16`) [V] | 0xa0-byte socket records | gated for foreign pids; the `0x10000`-flag ACL gap is known/closed (info leak only). |
| 3 | `netgetiflist` 125 | `0x80738800` → `0x8088f020` → `0x8088e5f0` [V] | buf, count, flags | **none** (0 gate calls in wrapper or 0xa2a-byte worker) [V] | 0x1e0-byte interface records (`copyout` loop `0x8088ee29`) | ungated **system-wide interface/address enumeration** (info leak). No cred check exists to be "uneven" with. Not a crossing. |
| 4 | `kqueueex` 141 | `0x8051b4c0` | filter/ident/flags | no cred gate; per-kq object | knote/kn_fop | closed (SCM/EVFILT lanes). |
| 5 | AIO 661–670, 726–727 | `0x805b81b0`…`0x805bb980` | create/submit/submit_cmd/multi_* | **661 `aio_submit` and 668 `aio_create` are SIGSYS-stubbed** (`0x805b81c0` = `jmp 0x80470620` → `0x8076aa20`) [V]; the rest have no cred gate (per-process objects) | per-process AIO ring | no privileged sink; the known ABA/UAF rows are race-gated and closed. |
| 6 | evf 538–546 | `0x80dd80a0`… | create/delete/open/wait/set/clear/cancel | no cred gate; only an optional `boot3/4` call in each create (`evf_create` calls `0x80d2d1e0`) [V] | per-process id table (`proc+0xc48`) | self-only (3-bit generation alias closed). |
| 7 | osem 549–556 | `0x80e3e930`… | create/…/cancel | same shape (one `boot3/4` call) [V] | per-process id table | self-only. |
| 8 | namedobj 557/558 | `0x80cec8b0` | create/delete | no cred gate; `boot3/4` optional step | per-process named object (`0x1000|subtype`) | self-only; name registry is cred-prefixed. |
| 9 | `ktimer` 235–239 | `0x808c9a30`… | create/delete/settime/gettime | id `<0x20` bound, no cred gate | POSIX timer object | self-only; clockid bounded, ops CFI-checked. |
| 10 | `budget` 568–571, 609, 610, 650 | `0x807af590`… | create/delete/get/set/getid/getptype | **bit62** for 568/569/570/571/609/650 (`0x807aff46`, `0x807af5bd`, `0x807afc3d`…); 610 is self/`pid==-1` only [P][V: `budget_create` and `budget_get` call `80810f20`] | global 5×0x168 budget table; `budget_delete` has no ownership check | bit62 gated; latent 15-entry stack write unreachable because create caps at 14. |
| 11 | APR 700–704 | `0x8084c460`… | submit/resolve/stat/wait/ctrl | app-context gate `0x80c06530` + `appid<0x1000 \|\| ==0x10300` (`0x8084c48e`…); `apr_ctrl` adds **bit62** (`0x8084df88`) [V] | appmgr request objects | appid-gated; ctrl bit62-gated. |
| 12 | `acinfo` 718–720 | `0x80c0c430`… | add/delete/get_all | authid 7 **or** 16 (`0x80c0c470/0x80c0c481`, `808110a0`/`80475460`) [V] | per-app slot array | gated. |
| 13 | `fgcinfo` 729–731 | `0x80c0cbc0`… | add/delete/get_all | authid 10/16/6 (`0x80c0cc00` → `80475460`=`808110e0`; `0x80c0ce71`; 731 → `80475468`=`80810fb0`) [V] | per-app 0xc8 records | gated. |
| 14 | `workspace_ctrl` 722 | `0x8085bbd0` | 1..0xe + `0x7fff0001` | devkit/testkit `0x80d2d1c0`/`0x80d2d1e0` and boot4 for the special cmd [V] | workspace objects | dead on retail. |
| 15 | app lifecycle 706–712 | `0x80c06600`… | mount/save/restore/delete | 706 = OR of authid 10/7/22-2e-101f/21-2d (`0x80c06645`..`0x80c06a70`); 707/710/711/712 = authid 7; `app_save` also bit62 [P][V: `app_save` calls `808110a0`] | app mount/state | gated. |
| 16 | `cffmgr_call` 732 | `0x809a6130` | cmd, subtype ≤6 | **single entry gate** `cap_check(0x2b3)` at `0x809a6170` [P] | cff records/copyout | gated (and the 0x48 copyin is exact). |
| 17 | `ipmimgr_call` 622 | `0x809eb760` | ~69 dispatched cmds | authid 7/6 for `0x100..0x133` bitmap subset (`0x809eb822`–`0x809eb869`); 7/22/2e/101f/10 for `0x271/0x372/0x473`; **all other cmds ungated** [V][P] | per-service RPC backends | ungated commands are **handle-gated**: every backend calls `referIpmiCB` (`0x80816b10`) and cmds 0/2/4 (the only handle creators) are policy-gated. Prior pass audited all backends; no user-length bug. |
| 18 | `regmgr_call` 532 | `0x80d15a70` | 0x00..0x46 | `cap_check(0x2aa)` at `0x80d15b16`; on denial only `cmd ∈ {0x18..0x1e,0x20,0x2f}` pass (`0x80d15b26`–`0x80d15b47`); cap holders then hit the RCMgr authid/bitmap policy at `0x80d15b4c`; **all writes** go through the per-entry ACL at `0x80d16de0` (`0x80d16f87`..`0x80d17049`) [V] | registry entries | see §3 (A4): bypassed commands are reads, a wipe helper, or data-ACL'd writes. |
| 19 | `blockpool` 653–673 | `0x80bb5eb0`… | open/map/unmap/batch/move | open/type checks and object-type gates; `blockpool_map` first compares `key` to `proc->[0x200]+0x20` (`0x80bb7733`) [V] | pool objects / vm map | type-gated; pool empty on retail. |
| 20 | `dmem_container` 586 / `set_vm_container` 559 / `mmap_dmem` 628 | `0x805d6a20`/`0x80ce1a60`/`0x80ce2a90` | — | `cap_check(0x2ad)` (`0x805d6a5f`, `0x80ce1aa6`); `mmap_dmem` = denyA (`0x808114f0`) + denyB (`0x80811530`) + `80811260` deny (`0x80ce2b3b`) [V] | DMEM/VM containers | gated. |
| 21 | `physhm` 629/630, `shm_*` 482/483 | `0x80b2b130`/`0x80a1c0d0` | — | `80811260` prefix/sentinel policy [V] | shm objects | closed (inert mapping); the `strlcpy` wrap lane stays prefix-bound. |
| 22 | `procctl` 689 | `0x80d08e90` → `0x80d09080` → `0x80d09320` | 1..8 | **per command**: 1 = `cap_check(0x168)` (`0x80d0938e`); 2/3/7 = self-only (`cmp rbx,[gs:0+8]`, `0x80d09542`, `0x80d09498`); 4/5/8 = `p_cansee` only; 6 = reap-kill of children after `p_cansignal` (`0x804b2880`) [V] | proc flags, reaper, parent-death signal, child pid list | gated per command. PROC_TRACE_CTL is self-only (not a cross-process trace hook); REAP_KILL is signal-only and `p_cansignal`-checked. |
| 23 | `sysctl` 202 | `0x80760b70` | MIB tree (1346 nodes) | Sony "approved" flag `oid+0x58` + `CTLFLAG_ANYBODY`/`priv_check(242)` on write + in-handler checks [P] | kernel tunables | the 9 WR\|ANYBODY nodes are all either CAP62/magic-cred/self-only; no write crossing. |
| 24 | `mdbg_call` 573 / `mdbg_service` 601 | `0x80ec6720` / `0x80eca4a0` | 573: one arg; 601: 40 cmds | 573 = bit62 at `0x80ec6750`; 601 = `td+0x529`/`proc+0x563` debugger state + authid 7 + bit62 + boot3/4 [V][P] | debugger / kernel rw-ish ops | gated; 601 is lethal on hardware, do not probe. |
| 25 | `fsc2h_ctrl` 708 | `0x80c55d10` | 5 args | devkit/testkit `0x80d2d1c0`/`0x80d2d1e0` **or** `cap_check(0x2ab)` (`0x80c55d37`) [V] | fs-cache→host | gated (0x2ab closed by probes 553–559). |
| 26 | `ampr_ctrl_debug` 721 | `0x8084e800` | 1..5 | cmd1/2 → `0x80cf25f0`/`0x80cf2630` (devkit-ish); cmd3/4/5 → **bit62** (`0x8084e8d4`, `0x8084e943`, `0x8084e998`) [V] | debug state | gated. |
| 27 | process lifecycle 561/562/614/651/621/652 | `0x804c4ae0`…`0x80e11c20` | pid/arg | 561/562/614/651 = bit62 at entry (e.g. `0x804c4afe`); 621 = authid 22/2e/101f; 652 = bit62 + authid [V] | suspend/resume/terminate | gated. |
| 28 | `notify_a53_bind_progress` 723 | `0x80c0d390` | 3 args | authid 7 (`0x80c0d3b3` → `808110a0`), else `return 1` [V] | a53 mailbox | gated. |
| 29 | `notify_app_event` 714 | `0x80c0b890` | app_id, event | **none** (no cred check; id_lookup by app id) [V] | other app's callback list | ungated cross-app **signal**; callback pointer range-checked (`0x80c0b9b1`). Logic/DoS only (see §3, A2). |
| 30 | credential syscalls 23/80/126/127/181/182/183/311/312 | `0x804b0f50`… | — | `priv_check_cred`: setuid `0x804b1068`, setgid `0x804b1683`, setgroups `0x804b1a50`, setreuid `0x804b1b99`…; `ktrace` = boot4 + `cap_check(0x2a6)`, `ptrace` = `cap_check(0x2a7)` (`0x80c45610`) [V] | cred fields | all gated; the 14.23 class (ptrace/ktrace/setgid) is *present* on 14.00. |
| 31 | `set_chicken_switches` 643 | `0x80c48090` (47 B) | one dword | **none** [V] | `proc+0xa34 |= user dword` | ungated write to own policy scalar; consumer = mprotect multimap check; inert for WebContent (§3, A1). |
| 32 | misc ungated scalars 560, 605, 675 | `0x806fe7c0`, `0x80c473d0`, `0x804db6f0` | — | none | global/td/global | 560 writes a global with **no reader in the image** [V]; 605 writes `td_retval` (`td+0x408`) for 4 magic opcodes; 675 sets the 2 MB-page globals `0x81cd67a0/0x82fa16f8/0x82fa0008` [V]. No authz consumer. |

### 2.2 cdevsw `d_open` / `d_ioctl` switches

Jail node set from probe214 (`host.log:41908`). "Gate" is the *first denial* on the
path WebContent takes.

| node (mode) | open gate | ioctl switch | gate coverage | verdict |
|---|---|---|---|---|
| `dmem0/1/2` (0777) [V] | `0x805da730`: denyA (`808114f0`) then denyB (`80811530`) then `80811260` print; no cap | `0x805da790`, 28 cmds | main: `unit==4 \|\| unit==p_dmem_container \|\| bit62 \|\| proc[0x588]&0x10`; extra bit62 for `0xc0288010/1b/1c` and `0xc030801e`; `0xc0208024` (the mapper) starts with `80811260` → EPERM | open+alloc pass; **both mapping commands denied**. The `unit==4` (dmem2) short-circuit is real but only exposes alloc/register/free, not a mapping. |
| `dmem/cnt0..3` | — | mman only | `80811260` deny (absent from jail anyway) | absent |
| `a53mm` (0777) | `0x80a32b40`: walks the global a53mm context list for `[ctx+8]+0xbc == pid`; no cred | `0x80a32c30` | context-present only | fails (no context for WebContent) |
| `a53mmsys` (0777) | `0x80a33ea0`: `return cap62 == 0` [V] | `0x80a33ee0` | bit62 | denied unless bit62 |
| `a53io` | mode 0600, not in jail | — | — | unreachable |
| `gc` (0666) | `0x8092d0a0`: authid 3 + authid chains | `0x8092e690` | authid 3 etc. | open `-1` on hardware |
| `dbggc` (0666) | devkit hw-id + `80811820`/`80810f80` | `0x80547470` | devkit | closed |
| `bt` (0666) | `0x80a5e5e0`: `80811260` → EPERM [V] | — | WebCore deny | closed |
| `hid`/`ajm`/`ajmi` (0666) | per-proc ctx, bit62 on the real report family | `cap62` inside switch | mixed | no ungated cred sink |
| `dce` (0666) | `0x808a0790`: **no cred test** | `0x808a0a40`: 7 top cmds; sub-dispatch `0x80a747d0` (0x29 subcmds, 6× bit62) and `0x80a73b50` [V] | un-gated subcmds are fixed-size copyin/copyout/query | open; no privileged sink |
| `sce_zlib` (0666) | `0x80a98540`: no cred | 3 cmds | vm-range checks only | open; DMA lifetime question closed |
| `camera` (0666) | `0x80cd41a0`: no cred | `0x80cd4960` (8.9 KB switch) | bit62 on a few cmds; everything else constant-size | open; read-only camera window |
| `uvd_dec/enc` (0666) | `0x8069f2e0`: service-authid / app-category | `0x8069f7c0` | authid 0x100f/0x1016 or category | open `-1` on hardware |
| `mp3` (0666) | `0x80c26060`: global enable + category/cap62 | `0x80c261b0` | — | open `-1` on hardware (known overflow unreachable) |
| `sbl_srv`/`encdec` | mode 0600 | `0x807acab0`/`0x808b53e0` | mode | unreachable |
| `fttrm` (0666) | `0x805bf470`: bit62 **or** authid `0x1012`/`0x1013` (`0x808113b0`/`0x808113d0`) [V] | `0x805bf4d0` | open | denied |
| `usbctl` (0644) | no `d_open` (0644 = O_RDONLY ok) | `0x80ed0af0` | the one write cmd `0x80045593` does `priv_check(td,0xe)` | no crossing |
| `gic` (0666) | no cred | `0x80cdd680` (346 B), **0 gate calls** [V] | fixed 0x470 copyin/out | no cred sink |
| `duid`/`rng` | — | fixed copyout | — | clean |
| `notification0/1/6/7` | unit-0 0666, unit-1 0600, 6/7 0666 | ring read/write | no cred gate; split copies | consumer question is a separate lane (unit 0 known) |
| `hmd_cmd`/`hmd_3da`/`hmd2_*` | no-op or hw-id (no cred) | fixed-size | — | no cred sink |

**Open-gate asymmetry answer (task item 4):** the only sibling pairs with different
open gates are `a53mm` vs `a53mmsys` (context vs bit62) and `sce_zlib` vs
`sce_zlib_sys` (0666 vs 0600 `0x80a981b6`) and `gc` vs `dbggc` (authid vs devkit).
None gives the un-gated sibling a state-changing sink: `a53mm` needs a context that
only the a53 loader makes, `sce_zlib`'s ioctls are vm-range-checked DMA submissions
with no credential effect, `gc`'s mapping is authid-gated. `dmem0/1/2` share one
cdevsw and one gate; only the *container unit* differs, and the mapper is separately
authid-denied. `uvd_dec/enc` share one cdevsw. `mp4`/`pass`/`log`/`ctrlp`/`devstat`
are not in the jail devfs.

---

## 3. Ranked near-misses (none is a privilege crossing)

I keep the task's bar: a genuine crossing must reach a *privileged* sink (credential/
flag write, object free, physical map, device/service control) that the caller should
not have. Each item below is the closest thing to that, with why it fails.

### A1 — `set_chicken_switches` 643: ungated write to `proc+0xa34` (self-policy only)

**Evidence [V].**

```
80c48090  push rbp; mov rbp,rsp
80c4809a  mov  esi,[rsi]              ; user dword
80c4809f  lea  rdi,[rip+0x94f36c]     ; "[KERNEL] set_chicken_switches(%x)"
80c480a8  call 0xffffffff80464fc0     ; printf
80c480ad  mov  eax,[rbx]              ; user dword
80c480af  mov  rcx,[r14+8]            ; td->td_proc
80c480b3  or   dword [rcx+0xa34],eax  ; proc->f |= user
80c480b9  xor  eax,eax; ret
```

No `cap_check`, no authid, no `priv_check`. A per-function scan of all 25,972
Ghidra function ranges finds exactly **four** references to disp `+0xa34` in the
whole image [V]:

| site | meaning |
|---|---|
| `0x805d3e3c` | `mov eax,[proc+0xa34]` inside `0x805d3e10` |
| `0x805d4414` | same inside the mprotect core |
| `0x80c480b3` | the write above |
| `0x80edbf51` | `mov dword [proc+0xa34],0` at proc/cred init |

`0x805d3e10(proc, …)` decodes bits 0/1/2 into modes 1/2/3 (0 if none):

```
805d3e3c  mov  eax,[rax+0xa34]
805d3e42  test al,1  ; jne -> 1
805d3e46  mov  ebx,2
805d3e4b  test al,2  ; jne -> 2
805d3e4f  shl  eax,0x1d; sar eax,0x1f; and eax,3  ; bit2 -> 3
```

Its only caller is the mprotect core `0x804d3e80` at `0x804d438a`, where the mode
selects the *GPU multimap check* (`case 1/2/3` at `0x804d43d3`+). Mode 0 (the
default, because `proc+0xa34` is zeroed at init) **skips** the check. Modes 1/2/3
*add* checks and can only (a) return EINVAL for the process's own mprotect, or
(b) in mode 1, clear the process's own `proc+0x588` bit `0x20` after a failed GPU
check (`0x804d44a1 and byte [rax+0x588],0xdf`). Mode 1 is itself unreachable for
WebContent because it is guarded by `test byte [proc+0x588],0x20`, which only the
privileged app-save path sets (`0x80c1388a or byte [r12+0x588],0x20`).

**Why not a crossing:** the field is self-only, and turning bits on makes mprotect
*stricter*, never more permissive. There is no reader that grants anything.

**Safe oracle:** `syscall(643, 0)` — OR-ing zero has no side effect; `0` proves
reachability, `0x4e`/SIGSYS proves the number is filtered. Only if that returns 0
is `syscall(643, 6)` (bits 1|2) worth trying to observe the mode-3 EINVAL; it only
restricts the caller's own mprotect.

### A2 — `notify_app_event` 714: ungated cross-app callback trigger

**Evidence [V].** `0x80c0b890` reads `app_id`/`event`, `id_lookup` through the global
app table (`0x80c0b8d3`), rejects `event ∉ {1,2}` (`0x80c0b916`), then walks
`obj+0x40` and calls each callback *only if* the pointer is inside the known
callback table (`0x80c0b9b1`–`0x80c0b9bf`: `sub; ror 3; cmp 0x197; jbe`). No cred
check, no caller-app-id check.

**Why not a crossing:** it is a **signal into another app's own callback list**, not
a kernel write and not a system-service call; the callback runs in the target app's
context with the target's checks. Prior sweep rated it "logic/cross-app signal".
This *is* an authz asymmetry (the app_id is not validated against the caller) and
would be a clean finding if any consumer treated `event` as a privileged action, but
the two events (1/2) are app-lifecycle notifications.

**Safe oracle:** `notify_app_event(0x7fffffff, 1)` → ENOENT from id_lookup; no
callback fires. Read-only.

### A3 — `netgetiflist` 125: no credential gate at all

**Evidence [V].** Wrapper `0x80738800` loads `buf/count/flags` and calls
`0x8088f020(buf,count,flags)`. Neither `0x8088f020` nor the 0xa2a-byte worker
`0x8088e5f0` contains a single call to any gate helper (cap62/cap_check/priv/ authid/
`0x80e5f870`). The record loop memsets 0x1e0 and `copyout`s 0x1e0 per interface
(`0x8088ee29`), bounded by `count` and the interface list.

This is the **asymmetry inside the net trio**: `netgetsockinfo` (102) gates foreign
pids with `flags&1` + `0x80e5f870`, while `netgetiflist` has no gate and reports
**system-wide** interfaces/addresses to any caller.

**Why not a crossing:** interface names/addresses/flags are host configuration, not
process data; the impact is a network-topology info leak (the same class the task
already closes for netgetsockinfo). No credential, object, or device state is
touched.

**Safe oracle:** `netgetiflist(buf, 8, 0)` — read-only, one record per interface;
compare the returned names with the ones visible from inside the jail (e.g. `lo`,
the app's own vlan). If it returns host interfaces, it confirms the leak.

### A4 — `regmgr_call` 532: nine command numbers bypass `cap_check(0x2aa)`

**Evidence [V].** Entry gate and denial path:

```
80d15b11  mov  esi,0x2aa
80d15b16  call 0xffffffff80d052d0     ; cap_check
80d15b22  test eax,eax
80d15b24  je   0x80d15b4c             ; cap granted -> authid/bitmap policy
80d15b26  lea  ecx,[r14-0x18]         ; cmd-0x18
80d15b2a  cmp  ecx,7
80d15b2d  jb   0x80d15cd6             ; cmds 0x18..0x1e allowed
80d15b33  cmp  r14d,0x2f ; je 0x80d15cd6
80d15b3d  cmp  r14d,0x20 ; je 0x80d15cd6
80d15b47  jmp  0x80d16b90             ; everything else: deny
```

The allowed set is `{0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x20,0x2f}`. Handlers
(cmds share one dispatcher):

* `0x18` (`0x80d16871`) → `0x80d16de0(..., r8d=2)`: **write** path (r8d=2 at
  `0x80d168b5`) — requires the entry ACL.
* `0x1a` (`0x80d1626d`) → `0x80d16de0(..., r8d=2)` (`0x80d162b1`): write.
* `0x1c` (`0x80d16942`) → `0x80d16de0(..., r8d=2)` (`0x80d16986`): write.
* `0x19` (`0x80d166fc`, `r8d=1` at `0x80d16740`), `0x1b` (`0x80d164c1`,
  `r8d=1` at `0x80d16505`), `0x1d` (`0x80d161d4`, `r8d=1` at `0x80d16218`): reads.
* `0x1e` → `0x80d1603a` → `0x80d0e5e0(id)` (query).
* `0x20` → `0x80d15db2`: needs `in_len==0x30`/`0x818`, then only continues if
  `cmd==0x2c` (`0x80d15e3c`), so it is an **error** for `0x20`; effectively inert.
* `0x2f` → `0x80d16ab0`: allocates `arg4` bytes, zeroes them, `copyout` to the
  user pointer (`0x80d16d90` → `0x80460e00`) — a secure-wipe helper.

The write ACL is data-driven and **does** require a WebCore bit. `0x80d16de0`
resolves the entry descriptor `r13` from the packed key, loads `esi = [r13+0x1c]`
(the entry's permission word), then:

```
80d16f87  call 0xffffffff80811260         ; WebCore-set?
80d16f91  call 0xffffffff808112a0         ; or 0x...1000000f/14
80d16fab  call 0xffffffff80810f60         ; cap bit60
80d16fef  (set path, r8d!=1)
80d16ffe  test sil,0x20                   ; entry write bit
80d17002  jne  0x80d17083
...
80d1703b  shr  esi,0xc
80d1703e  andn eax,esi,[rbp-0x2c]         ; ~(flags>>12) & authz
80d17049  jne  error 0x800d021f
```

With `authz=1` (WebContent matches `80811260`), the `andn` requires entry flags bit
`0x1000` for read and `0x2000` for write in addition to the `0x10`/`0x20` bits. So
a write only lands on a registry entry the image explicitly marks WebCore-writable.

**Why not a crossing:** the bypassed commands are (a) reads, (b) a wipe helper, and
(c) three writes (`0x18/0x1a/0x1c`) that are still ACL-checked per entry. There is no
ungated write to an arbitrary entry. This is the closest thing to "the same switch
skips the gate" in the image, and it is intentional (settings clients must read/write
their own keys).

**Safe oracle:** `regmgr_call(0x19, key, out, in, 0x10?)` for a known WebCore-readable
key; or `regmgr_call(0x18, key, flags, in, len)` against a key known to lack bit
`0x2000` → expect `0x800d021f`. Both are self-contained; the write test should use a
WebCore-owned key only (not a system key), so it either fails the ACL (proving it) or
writes an app-visible setting (no system effect).

### A5 — `ipmimgr_call` 622: authid covers only `0x100..0x133`

The gate map (verified bytes match the prior table): bitmap `0xf8fff000000d5` over
`cmd-0x100`, requiring authid 7 or 6; bitmap `0x6000000000000` for `0x131/0x132`
(authid 7 or 22/2e/101f); explicit `0x271/0x372/0x473` requiring 7/22/2e/101f/10.
Everything else — `cmd 0..5, 0x10, 0x201..0x271, 0x302..0x320, 0x400..0x493, 0x520`
— is ungated at the wrapper. The prior backend audit showed why that is not a hole:
**every** backend that moves user memory first resolves an ipmimgr handle with
`referIpmiCB` (`0x80816b10`), and the only handle creators (cmd 0 server, cmd 2
client, cmd 4 session) are policy-gated (cmd 0 requires the `80811260` set **and**
bit62, `0x808fbd9c`). With no handle every backend returns ENOENT before any copy.

**Verdict:** ungated but object-gated; no privileged sink. (Prior report's C1/C2 are
packet-producer races, not WebContent primitives.)

### A6 — `procctl` 689 cross-process status reads (info only)

`cmd 4` (`PROC_REAP_STATUS`) and `cmd 8` (`PROC_TRACE_STATUS`) accept another pid
after only `p_cansee` (`0x804b0a00`) and return proc flags/pid counters
(`0x80d094d1`, `0x80d09504`). `cmd 6` (`PROC_REAP_KILL`) walks children and calls the
signal helper `0x80768180` only after `p_cansignal` (`0x804b2880`). `cmd 7`
(`PROC_TRACE_CTL`) is self-only (`0x80d09542`), so it cannot be used to make another
process traceable.

**Verdict:** cross-process *observation* (a reaper/trace-state oracle) and a
signal-only kill of your own children; no write, no trace-enable of a foreign
process. Not the 14.23 ptrace class.

### A7 — `dmem2` `unit==4` short-circuit

`dmem_ioctl` main gate treats `unit==4` as privileged, and `dmem2`'s unit is 4, so
all 28 commands pass the main gate on `/dev/dmem2` without cap62 or
`proc+0x588&0x10`. The three commands that would matter are still gated
separately: `0xc0288010/1b/1c` add bit62, `0xc030801e` adds `unit==4 && (bit62 ||
proc[0x588]&0x10)`, and `0xc0208024` (map registered range) begins with
`80811260` → EPERM. What remains is allocation/registration/free-extent query, all
bounds-checked (and the known OOB-container DoS).

**Verdict:** not a crossing; alloc-only.

---

## 4. Explicitly ruled out (do not re-open)

| claim | why it is dead |
|---|---|
| indirect syscall (`syscall(0, n, …)`) bypasses per-syscall policy | row 0 `sy_call = 0x80470620 → 0x8076aa20` → SIGSYS |
| `set_chicken_switches` 643 toggles a privilege | `proc+0xa34` has only the mprotect-policy readers; bits default 0 and only add self-checks |
| `debug_init` 560 sets a debug/priv global | its global `0xffffffff83783a5c` has **no reader** in the image (per-function scan found only the load+store inside 560) |
| `reserve_2mb_page` 675 is an authz switch | globals consumed only by the 2 MB-page allocator/promotion paths (`0x805944dc`, `0x805946bb`, `0x804d0d0d`, …) |
| `workaround8849` 605 writes a security field | `[td+0x408]` is `td_retval[0]` (same field `set_vm_container` and `is_in_sandbox` write on return) |
| `notify_a53_bind_progress` 723 is ungated | `0x80c0d3b3 call 808110a0`, `je` → authid 7, else `return 1` |
| `procctl(PROC_TRACE_CTL)` enables tracing of another process | self-only (`0x80d09542`) |
| `mmap_dmem` 628 / `dmem_container` 586 / `set_vm_container` 559 | `808114f0`+`80811530`+`80811260` / `cap_check(0x2ad)` / `cap_check(0x2ad)` |
| `mkqeueex`/`netcontrol` known bugs | closed in their dedicated reports; netcontrol has no cred gate but its sinks are socket-object state |
| `bt`, `hid`, `ajm(i)`, `gc`, `dbggc`, `uvd_*`, `mp3`, `sbl_srv`, `encdec`, `fttrm`, `a53io` | open gate fails or node absent (see §2.2) |
| `a53mm` vs `a53mmsys` alias | different gates but neither exposes a state sink to WebContent |
| `devstat` / `sdmamini` / `idata` / `dldbg` / `mp4` | not in the jail devfs |
| `procctl` REAP_ACQUIRE | self-only; cannot reaper another process |
| `sysctl` WR\|ANYBODY nodes | all CAP62/magic-cred/self-only (prior tree audit) |
| `regmgr` `0x18/0x1a/0x1c` writes | per-entry ACL requires the WebCore bits `0x2000` and `0x1000` |

Also confirmed for the record: `setgid` `0x804b1683`, `setgroups` `0x804b1a50`,
`setresgid` `0x804b235c` all call `priv_check_cred` with a priv (0x34/0x36), and
`ptrace` `0x80c45610` calls `cap_check(0x2a7)`, `ktrace` `0x80d2d230`(boot4) +
`cap_check(0x2a6)`. The 14.23 "missing hook" trio is present and enforced here.

---

## 5. What a real finding in this lane would have looked like

For the record, and to make future diffs cheap, a genuine bug in this lane would be
one of:

1. a `cap_check`/`priv_check` with a **wrong argument order or a `test`/`jne`
   inverted** (e.g. `je` instead of `jne` on the deny path);
2. a command whose handler is shared with a gated command but whose data path
   reaches the same sink *before* the shared gate (the regmgr/ipmimgr dispatchers
   were checked for exactly this: every sink is after the shared ACL/handle
   resolution);
3. a `d_open` on a sibling node that forgets the credential test of the other node
   **and** exposes a state-changing ioctl (none of the six sibling pairs does);
4. a flag/field that flips a gate branch (the `netgetsockinfo 0x10000` shape). I
   scanned all 20 `80811260`/`808112a0` call sites and all `+0x2c`/`+0x34` style
   bit tests reachable from them; the only flag-conditional skip is regmgr's cap
   exemption, which is ACL-backed.

No instance of 1–4 was found.

---

## 6. Residual runtime value and the single next step

**The one unresolved input is `cred+0x60` bit 62.** Every "denied" row above is
denied *because* uid 1 fails `priv_check_cred`; if bit62 were set, the cap-gated
multiplexors would *pass their gates*, and the census would change from "gated" to
"wide open" for: budget (568–571, delete has no ownership check), APR ctrl (704,
unbounded `M_WAITOK`), dmem privileged commands (`0xc030801e` arbitrary DMEM map),
regmgr (full command set), `a53mmsys`, `uvd_*`, `hid`, `fttrm`, `a53mm`'s ioctl,
`process_terminate`, `suspend_process`, and the mdbg family. So bit62 is the hinge
of this whole lane, not a detail.

Prior evidence says bit62 is **clear** for WebContent — `mmap_dmem` returned EPERM
at the `80811260` test (probe169), `sandbox_path` failed, `pfs/dpfs2` failed in
probes 553–559 — but none of those *directly* reads bit62, and probe218 discarded
the errno on the two dmem privileged commands, so the bit has never been read.

**Single next step (worth one boot, read-only):**

```
get_authinfo(0, out[0x88])            ; syscall 587, handler 0x806ea4e0
  out[0x00..0x07] = sceAuthId
  out[0x08..0x0f] = sceCaps & 0x7000_0000_0000_0000   ; bits 60,61,62
```

`get_authinfo` masks exactly the top three cap bits (the same range that contains
bit62), and `get_proc_type_info(612)` is an ungated cross-check (`0x80555680`,
`copyin` 8 then a fixed record). One call classifies the entire cap-gated census:
if `out[8] & 0x4000_0000_0000_0000 == 0`, this report is final; if it is set, the
ranked list in §3 must be re-read with the gates *passing*, and `budget_delete`,
`apr_ctrl 0x32`, and `dmem 0xc030801e` become the top three to re-audit (all three
are already understood; the danger is their *reachability*, not their code).

Do **not** boot for A1–A7 themselves: each oracle above either writes only the
caller's own state (643) or is read-only (125/714/procctl-status). They are
census-completeness probes, not exploit probes.

---

## Appendix — exact evidence index

| item | bytes / address |
|---|---|
| dispatcher | `0xffffffff805f7ff0`; gate call `0x805f849e e8ed2c5100`; dispatch `0x805f8603 call r12` after CFI `cmp r13,0x3a5` |
| sysent flag gate | `0xffffffff80b0b190`: `8b4e2c 31c0 f6c101 750a b84e000000 f6c106 7401 c3` |
| sysent | `0xffffffff810aa830`, stride `0x30`, 735 rows, RO LOAD; `+0x2c` = 1 for 509 rows, 4 for 226; stub handler `0x8076aa20` on 239 rows (188 of them also `+0x2c=4`) |
| SIGSYS stub | `0xffffffff8076aa20`: `c78578ffffff0c000000` (SIGSYS), `c7458006000100` (`si_code 0x10006`), `b84e000000` |
| cap_check | `0xffffffff80d052d0`: `488bbf40010000` / `e93ffeffff` |
| priv_check_cred | `0xffffffff80d05120`; uid-0 grant `80d051cd cmp [r14+4],0`; bit62 arm `80d051f8 → 80810f20` |
| cap62 / cap60 / WC-set | `0x80810f20` (`shr 0x3e`), `0x80810f60` (`shr 0x3c`), `0x80811260`, `0x808112a0` |
| netcontrol | `0x80738670` → `0x80cf40a0` (1919 B), 0 gate calls |
| netgetiflist | `0x80738800` → `0x8088f020` (192 B) → `0x8088e5f0` (2602 B), 0 gate calls; `copyout 0x1e0` at `0x8088ee29` |
| netgetsockinfo | `0x80738790` → `0x80aa5950` → `0x80aa4f40` (2539 B); `0x80e5f870` at `0x80aa59e6`, `0x80aa59fd/5a16` |
| ipmimgr gate | `0x809eb822`–`0x809eb869`, `0x809eb936`–`0x809eb95f`; handle resolver `0x80816b10`; cmd-0 gate `0x808fbd9c` |
| regmgr | `0x80d15a70`; cap at `0x80d15b16`; exempt `0x80d15b26`–`0x80d15b47`; ACL core `0x80d16de0`, WebCore tests `0x80d16f87`/`0x80d16f94`, `andn` `0x80d1703e`, write bits `0x80d16ffe`/`0x80d1703e` |
| chicken switch | `0x80c48090` (47 B); `0x80c480b3 0981340a0000`; readers `0x805d3e3c`, `0x805d4414`, init `0x80edbf51`; mode decoder `0x805d3e10`; caller `0x804d438a`; mode-1 clear `0x804d44a1` |
| debug_init | `0x806fe7c0`; global `0xffffffff83783a5c` (only load/store in 560) |
| 675 | `0x804db6f0`; globals `0xffffffff81cd67a0`, `0xffffffff82fa16f8`, `0xffffffff82fa0008` |
| procctl | `0x80d08e90` → `0x80d09080` → `0x80d09320`; cmd1 cap `0x80d0938e`; self-only `0x80d09498`/`0x80d09542`; kill `0x804b2880`/`0x80768180` |
| cred syscalls | setgid `0x804b15b0` priv `0x804b1683` (0x34); setgroups `0x804b1880` priv `0x804b1a50` (0x36); ptrace `0x80c455a0` cap `0x80c45610` (0x2a7); ktrace `0x807f0620` boot4 + cap 0x2a6 |
| devices | dmem open `0x805da730`, ioctl `0x805da790`; a53mm open `0x80a32b40`; a53mmsys `0x80a33ea0`; fttrm open `0x805bf470`; gic ioctl `0x80cdd680` (346 B, 0 gate calls); dce ioctl `0x808a0a40`, sub-dispatch `0x80a747d0` (bit62×6) |

*No hardware was touched; nothing was committed, pushed or uploaded; only this file
was written.*
