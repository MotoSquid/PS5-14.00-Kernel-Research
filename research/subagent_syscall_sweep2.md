# Syscall sweep 2 — reachable-but-unaudited handlers, PS5 14.00

**Status:** static only (2026-11-30). No hardware, no commits, local-only.
**Image:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026). VA→file `fo = VA − 0xffffffff80210000 + 0x10000`.
**Inputs:** `dump/sysent_1400.csv`, `dump/ghidra_out/syscall_reach_offline.csv`.
**Method:** capstone 5.0.7 linear disassembly (`research/kd.py*`), every claim below is an
instruction address in the ELF. Handlers already covered by
`research/unaudited_surface.md`, `subagent_length_surfaces.md`, `subagent_vm_mmap.md`,
`audit_socket_options.md`, `subagent_kqueue_scm.md`, `subagent_netcontrol.md` were **not**
re-litigated.

## Bottom line

Across ~30 handlers that copy user data and then allocate / write / free / index, **no new
kernel memory-corruption primitive was found.** Every 32/64-bit size and count is bounded
before use, every user-supplied index is range-checked, and the Sony object families
(`evf_*`, `osem_*`, `ktimer_*`, `apr_*`, `workspace_ctrl`, `ampr_ctrl_debug`,
`acinfo_*`, `fgcinfo_*`) either gate on a cred/authid/cap/global-state check or cap the
count. The only new kernel-side defect found is a **deterministic panic** (DoS):
syscall 734 `trace_ctrl` jumps into `0xCC` padding.

Ranked residual leads (all weak):

| # | syscall | handler | what happens | missing check | primitive |
|---:|---|---|---|---|---|
| 1 | 734 `trace_ctrl` | `0xffffffff8030edb0` (thunk `0xffffffff804713c0` = `jmp`) | thunk target is `int3` fill; executing it raises `#BP` in kernel mode | no implementation at all | kernel panic (DoS only, immediate) |
| 2 | 607 `get_self_auth_info` | `0xffffffff80ce1c60` | `copyinstr(path, zone_0x400, 0x400)` → kernel `openat` of a caller path → `copyout(0x88)` | authid compare `0x80811b90(cred+0x58, rec)` at `0x80ce1efd` (likely deny) | at most an auth-record leak; the file open happens **before** the authid check |
| 3 | 700–704 `apr_*`, 709 `streamwrite`, 706 `begin_app_mount` | `0xffffffff8084c970`, `0xffffffff8084df60`, `0xffffffff8084e800`… | 4 KiB appmgr RPC parsers, some with user pointer arrays | entry gate `0x80c06530` requires `proc+0x578 != 0` (appmgr ctx) + app-type `0x10000..0x1ffff` | none found; reachability oracle only |

## Evidence

### 1. `trace_ctrl` 734 — panic landmine

```
804713c0  e9 ebd9e9ff        jmp 0xffffffff8030edb0      ; sysent thunk
8030edb0  cc                 int3                        ; ... 0xCC fill to 0x8030ee09
```
No other sysent handler in the table points at `0xCC` fill (scanned all 737 rows).

### 2. `get_self_auth_info` 607 — 0x400 zone is real, authid gate

```
80ce1c99  call 0x80644270             ; uma_zalloc(zone_0x400)
80ce1cb8  mov edx, 0x400
80ce1cc5  call 0x80461530             ; copyinstr(user_path, zone, 0x400)  <- exactly fits
80ce1d08  call 0x80802730             ; kernel open of the caller-supplied path
80ce1efd  call 0x80811b90             ; authid compare on cred+0x58
80ce1f41  call 0x80460e00             ; copyout(0x88) to uap->arg1
```
Zone item size proof: `uma_zcreate(name, 0x400, …)` at `0x80802957`, stored to
`0xffffffff839115e0` at `0x80802991` (the pointer loaded at `0x80ce1c8d`). `copyinstr`
with len 0x400 into a 0x400 object cannot overrun.

### 3. `kqueueex` 141 — bounded, refcount path already audited

```
8051b56c  mov edx, 0x102            ; M_WAITOK|M_ZERO
8051b571  call 0x80e314c0           ; malloc(0x128)
8051b66e  mov edx, 0x1f
8051b67d  xor ecx, ecx
8051b67f  call 0x80461530           ; copyinstr(name, obj+0xf8, 0x1f); 0xf8+0x1f < 0x128
```
The only residual is the fd/refcount race already recorded in `subagent_kqueue_scm.md`.

### 4. `ktimer_*` 235–239 — id range-checked

```
808c924b  cmp r13, 3 ; jl  fail          ; signed, settime
808c9262  cmp r13d, 0x20 ; setae         ; unsigned upper bound
808c9271  mov r13, [rax+r13*8+0x20]      ; slot lookup, in range
```
`getoverrun` repeats the same pair at `0x808c95a3/0x808c95b6`. Copyins are fixed
(`0x50` at `0x808c87de`, `0x20` at `0x808c920c`). `thr_set_ucontext` 635 is
`mov eax,0x4e; ret` at `0x80641d70` (ENOSYS).

### 5. `apr_resolve` 701 — count and array both bounded

```
8084c9a6  call 0x80c06530            ; 2 if proc+0x578 == 0  -> return 0x2d
8084c9bf  cmp eax,0x1000 ; setae
8084c9c7  cmp eax,0x10300 ; setne
8084ca0a  lea rcx,[r8-0x401]
8084ca52  cmp rcx,-0x400 ; jb error   ; count in [1,0x400]
8084cb46  call 0x80e314c0            ; malloc(count*8)
8084cb75  call 0x80460eb0            ; copyin(user_vec, buf, count*8)
```
`0x8084cb2f lea rbx,[r8*8]` is 64-bit (`r8` zero-extended), so no `size*count` overflow.

### 6. `workspace_ctrl` 722 — exact-length dispatch + capped array

```
8085be09  mov edi,[rbp-0x1b0]        ; count from the 0x30-byte request struct
8085be1a  cmp ecx,0xfffffc00 ; jb     ; count in [1,0x400]
8085be3b  shl rdi,3
8085be4b  call 0x80e314c0            ; malloc(count*8) <= 0x2000
8085be85  call 0x80460eb0            ; copyin(count*8)
```
Entry gate is global run-state (`0x80d2d1c0` / `0x80d2d1e0`), not a credential.

### 7. `aio_suspend` 315 and `uuidgen` 392 — the two classic count bugs, both patched

```
80da69ab  call 0x80d052d0            ; cap_check(0x2ab) -> gates the whole call
80da69b8  cmp dword [r15+8],0x10 ; ja ; nent <= 16
80da770a  mov esi,0x80               ; dedicated zone, item size 0x80
80da7726  mov [zone],rax
80da6a4c  call 0x80460eb0            ; copyin(nent*8) <= 0x80  -> exact fit
```
```
806121f2  lea eax,[r15-0x801]
806121fe  cmp eax,0xfffff800 ; jae    ; count in [1,0x800]
80612219  shl r12,4
80612223  call 0x80e314c0            ; malloc(count*16)
80612259  call 0x80460e00            ; copyout(count*16)
```
Note `r12` is 64-bit, so even without the cap the multiply could not truncate; the cap is
present anyway.

## Checked and cleared (one line each)

| # | handler | reason |
|---:|---|---|
| 102/125 | netgetsockinfo / netgetiflist | count cap + 64-bit stride + zeroed record (`subagent_length_surfaces.md` §3/§4) |
| 113 socketex | `0x807385fe` `copyinstr(name, so+0x4c0, 0x20)` into the 32-byte `socketName` |
| 114 socketclose | same `fdrop` shape as netcontrol; no user data |
| 141 kqueueex | `copyinstr` 0x1f into a 0x128 object; see §3 |
| 202 `__sysctl` | standard `copyin(CTL_MAXNAME)` + bounded copyout; `KERN_PROC_*` blocked |
| 235–239 ktimer_* | see §4 |
| 315 aio_suspend | see §7 (cap 0x2ab + zone 0x80) |
| 327/329 sched_setparam/setscheduler | 4-byte copyin; setscheduler needs `cap_check(0xcc)` at `0x807ac5fd` |
| 392 uuidgen | see §7 |
| 442/443 thr_suspend/thr_wake | no user buffer; `uap->arg0` is a timespec pointer handled by the standard path |
| 456 sigqueue | `copyin(sigval)` only, standard |
| 457–461 kmq_* | all five rows share `0x80b0b180` → `0x80470620` → `0x8076aa20`, which returns `0x4e` (ENOSYS) |
| 464 thr_set_name | `memset(0x20)` + `copyinstr(…,0x20)` at `0x806415b0` |
| 481 thr_kill2 | builds a `ksiginfo`, no user buffer |
| 466 rtprio_thread | 4-byte copyin at `0x806a900d`; cmd 2 behind cred-bit `0x80810f20` |
| 482/483 shm_open/shm_unlink | 0x400 name buffer, bounded `copyinstr`; NEG in `subagent_vm_mmap.md` |
| 532 regmgr_call | EPERM (probe38) |
| 538–546 evf_* | object lookup `0x805a2620` masks id to 13 bits and compares with `(cap<<7)-1` at `0x805a266c`; all copy sizes fixed |
| 549–556 osem_* | same lookup; `post` requires value>0; `cancel` copyout 4 |
| 557/558 namedobj_* | create reachable, consumer `mdbg_service` gated (prior audit) |
| 559/586 set_vm_container / dmem_container | `cap_check(0x2ad)` at `0x80ce1aa6` / `0x805d6a5f` |
| 568–571/609/610/650 budget_* | cred-bit `0x80810f20` at `0x807aff4d` and siblings |
| 587 get_authinfo | `p_cansee` (`0x804b0a00`) then fixed 0x88 copyout |
| 588 mname | `vmspace` range check at `0x80ce1b73`–`0x80ce1b93`, then `copyinstr(…,0x20)` |
| 603 rdup | `cap_check(0x2ab)` at `0x8093b01b` before any fd-table access |
| 607 get_self_auth_info | see §2 (safe; authid gated) |
| 616 thr_get_name | `strlen` bounded to 0x1f at `0x806416ef`, copyout `len+1` |
| 622 ipmimgr_call | wrapper `len<=0x40` (prior audit); backends residual |
| 631–635 thr_*_ucontext | 635 = ENOSYS stub; 634 copies out a fixed frame |
| 637 set_phys_fmem_limit | requires len>=0x11 and pid 0/self; quota counter only |
| 675 reserve_2mb_page | `0x804db6f0` writes two globals, ignores arguments (stub) |
| 689 procctl | standard copyin of the per-command struct |
| 693/694 numa_* | fixed 8-byte copyin (`0x80bd72ab`) / copyout; no user length |
| 700–704 apr_* | see §5; entry gate is process state, array copy bounded |
| 708 fsc2h_ctrl | `cap_check(0x2ab)` |
| 709 streamwrite | per-command exact lengths, `len 1..0x40` at `0x80eb1d1b` into a 0x48 stack slot |
| 715 ioreq | 4-byte copyout or cred-bit-gated 4-byte write |
| 716 openintr | thin wrapper to `kern_openat` (`0x80b057b0`) |
| 718 acinfo_add | fixed 0xd0 copyin (`0x80c0c4b8`), size field checked, priv gate `0x80475460` |
| 719/720 acinfo_* | lookup + fixed-size copyout |
| 721 ampr_ctrl_debug | cmd 1..5, exact payload lengths (`0x8084e85d`, `0x8084e8e1`), copyout only |
| 722 workspace_ctrl | see §6 |
| 725 mmap2 / 548 batch_map / 628 mmap_dmem | NEG/GATE in `subagent_length_surfaces.md`, `subagent_vm_mmap.md` |
| 729 fgcinfo_add | fixed 0xd0 copyin (`0x80c0cc37`), size field checked, same priv gate |
| 732 cffmgr_call | `cap_check(0x2b3)`, fixed 0x48 copyin |
| 734 trace_ctrl | **panic landmine**, see §1 |

Also spot-checked and clean: `getsockname`/`getpeername` (4-byte `*alen` copyin at
`0x8073b9ad`, `min`-bounded copyout at `0x8073ba05`), `select` (`nd<0` EINVAL at
`0x806f5fd5`, "bits beyond lastfile" scan at `0x806f6040`), `netabort` (after clearing bit 24
it only calls `soabort`), `get_phys_page_size` (returns `1`/EPERM unless `0x808118d0` passes; 8-byte copyout).

## Not audited (out of ranked set)

`begin_app_mount` 706, `app_save/restore` 710–712, `notify_app_event` 714,
`dynlib_get_info*` 608/656/672, `dl_get_metadata` 604, `bpf`/`ktrace`/`utrace`
(privileged), `ipl`/`shm` SysV (single stub).
