# The eight non-stub filter candidates — instruction-level read (PS5 14.00 / 14.22)

**Status:** read-only static subagent pass, 2026-12-07. No hardware, no console, no
commits/pushes/uploads, no files outside this repo. Only this file was written.
**Target:** `dump/kernel_1400/kernel_1400.elf` (build root `J03984597`, Sep 9 2026).
Cross-check image: `dump/kernel.elf` (14.22, `J04018345`, Oct 27 2026).
Both are ELF64 with the text LOAD at VA `0xffffffff80210000`, file offset `0x10000`;
for every load in both files `file_offset = VA − 0xffffffff80200000` (the R and RW
LOADs tile the same linear map), so one `off()` works for code and data.
**Method:** capstone 5.0.7 over the raw bytes, disassembling each handler from its
exact Ghidra entry in `dump/tmp_diff/funcs_1400.txt` / `funcs_oct.txt` (entry + size,
so no linear-sweep desync). Every claim below marked PROVEN is a capstone-decoded
instruction at the stated VA with the stated bytes. Helper names are from the task
map plus the new identifications in §1.0.
**Inputs:** `dump/sysent_1400.csv`, `dump/tmp_diff/sysent_oct.csv`,
`research/subagent_concurrency_1422.md`, `research/subagent_full_sysent_reachability.md`,
`research/subagent_remaining_syscalls.md`, `research/subagent_syscall_sweep_700.md`,
`research/subagent_taint_sweep.md`, `research/subagent_length_surfaces.md`,
`research/subagent_aio_sony.md`, `research/subagent_aio_fresh_lifetime.md`,
`research/subagent_uaf_vm_aio.md`.

---

## 0. Bottom line

* **All eight are safe to call with the probe552 argument set on 14.00.** Five of the
  eight never reach any user-memory access at all, because the refusal is a
  credential/boot-mode gate that fires on the first few instructions. The three that can
  reach a `copyin` (`streamwrite`, `budget_create`) do so only with a kernel-clamped
  length into an exactly-sized destination.
* **`get_self_auth_info` 607 is the only one of the eight with no credential gate at
  all, and the only one that consumes a user pointer before any check.** It is still
  bounded: the pre-gate access is a `copyinstr` of at most `0x400` bytes into a
  **`0x400`-byte UMA item (`"NAMEI"` zone, PROVEN)**, i.e. an exact fit, and the
  handler's out-buffer is fully overwritten before `copyout`.
* **No memory-safety candidate among the eight.** The one real bug in the set is the
  already-recorded `apr_ctrl` 704 command `0x32` unbounded `M_WAITOK|M_ZERO`
  allocation (OOM, not corruption), and it sits behind bit-62 (EPERM 1).
* **14.22 delta: none.** All eight functions are instruction-for-instruction identical
  between 14.00 and 14.22 — same size, same instruction count, and the only operand
  differences are local branch targets shifted by exactly the function's address
  delta (§2.1). Nothing was tightened or removed in the later build.
* **A useful by-product for probe interpretation:** the "denied" errno is *not*
  uniform. `cpuset`/`budget_create` return **0x4e ENOSYS**, `apr_ctrl`/`workspace_ctrl`/
  both AIO calls return **1 EPERM**, `streamwrite`'s appmgr gate returns **2 ENOENT**,
  and argument-level refusals return **0x16 EINVAL**. A probe that treats ENOSYS as
  "not filtered" would mis-read five of these.

---

## 1. Per-handler analysis (14.00)

Common call ABI (from the 14.00 handlers): `rdi = struct thread *td`,
`rsi = struct syscall_args *uap` where `uap[0]` is at `+0x00`, `uap[1]` at `+0x08`,
`uap[2]` at `+0x10`, `uap[3]` at `+0x18`, `uap[4]` at `+0x20`. Arguments are *kernel*
copies of the register values, so `uap[i]` is always readable; only the *values* can be
attacker-chosen. "User pointer" below means a value taken from `uap` and used as an
address.

### 1.0 Two helper facts this report depends on (newly verified)

* `0xffffffff80810f20` is the bit-62 predicate. Body:
  ```
  ffffffff80810f20  55                 push rbp
  ffffffff80810f24  488b4760           mov  rax,[rdi+0x60]      ; cred->cr_flags
  ffffffff80810f28  48c1e83e           shr  rax,0x3e
  ffffffff80810f2c  83e001             and  eax,1
  ffffffff80810f30  c3                 ret
  ```
  i.e. `(cred->qword@0x60 >> 62) & 1`.
* `0xffffffff80d052d0` **is called with `td`, not `cred`**; it loads the cred itself:
  ```
  ffffffff80d052d0  55                 push rbp
  ffffffff80d052d4  488bbf40010000     mov  rdi,[rdi+0x140]      ; td->td_ucred
  ffffffff80d052dc  e93ffeffff         jmp  0xffffffff80d05120  ; cred_has_cap(cred, cap)
  ```
  `0xffffffff80d05120` returns **0 = granted, 1 = EPERM**. For each Sony
  capability this report relies on (`0x2a4`, `0x2a7`, `0x2ab`, `0x2ad`, `0x2b3`,
  decoded from the `0x2b2`-entry table at `0xffffffff81b14908`, index `cap-2`) the
  per-cap jump-table entry is
  `0xffffffff80d051f8`, which re-tests bit-62 and refuses with `eax = 1` when it is
  clear:
  ```
  80d051d4  b801000000         mov  eax,1
  80d051f8  4c89f7             mov  rdi,r14
  80d051fb  e820beb0ff         call 0xffffffff80810f20      ; bit-62
  80d05202  b801000000         mov  eax,1
  80d05207  83f901             cmp  ecx,1
  80d0520a  0f8528ffffff       jne  0xffffffff80d05138      ; no bit-62 -> EPERM
  ```
  So `cap_check(td,0x2ab)` and `bit62_pred(cred)` are the *same* test for the AIO
  calls, but the codepaths return different errnos (1 vs 0x4e). PROVEN.

---

### 1.1 syscall 607 — `get_self_auth_info` — handler `0xffffffff80ce1c60`

Function extent `0xffffffff80ce1c60..0xffffffff80ce1f55` (size 757 = `0x2f5`,
`funcs_1400.txt`), canary at `rbp-0x30`, frame `sub rsp,0x1b8` (`80ce1c6d
4881ecb8010000`).

**Argument layout**

| slot | offset | use |
|---|---|---|
| uap[0] | +0x00 | **user pointer** — NUL-terminated path string (in) |
| uap[1] | +0x08 | **user pointer** — 0x88-byte out struct (`copyout` len `0x88`) |

narg 2 (CSV). No length argument anywhere.

**First gate(s): there are none.** Enumerating all 23 `call`s in the body
(`80ce1c99, 1cb3, 1cc5, 1d08, 1d14, 1d2b, 1d94, 1da3, 1db4, 1dfb, 1e17, 1e1f, 1e3a,
1e63, 1e6e, 1eb3, 1ebb, 1ecc, 1edd, 1efd, 1f2d, 1f41, 1f4e`) shows **no `cap_check`,
no `0x80810f20`, and no authid predicate executed before the work is done** — the one
authid-shaped call in the body (`0x80811b90`) runs *after* the namei, the vnode
inspection and the lock, and only decides whether the result is copied out (see
below). The handler is reachable for any credential that the syscall filter admits.

**User pointer touched BEFORE any check — yes (the probe552 safety question)**

```
ffffffff80ce1c7e  ba02000000         mov  edx,2                 ; M_WAITOK
ffffffff80ce1c8d  488b3d4cf9c202     mov  rdi,[rip+0x2c2f94c]   ; "NAMEI" uma zone
ffffffff80ce1c94  4c8b26             mov  r12,[rsi]             ; *** uap[0] = user path ptr ***
ffffffff80ce1c97  31f6               xor  esi,esi
ffffffff80ce1c99  e8d22596ff         call 0xffffffff80644270   ; uma_zalloc_arg(zone,0,2)
ffffffff80ce1cae  4889c6             mov  r14,rax               ; r14 = kbuf
ffffffff80ce1cb8  ba00040000         mov  edx,0x400             ; bound
ffffffff80ce1cc5  e866f877ff         call 0xffffffff80461530   ; copyinstr(user_path, kbuf, 0x400)
ffffffff80ce1cca  85c0               test eax,eax
ffffffff80ce1ccc  7408               je   0xffffffff80ce1cd6
ffffffff80ce1cce  4189c5             mov  r13d,eax              ; return the copyinstr errno
```

That is the whole of the pre-gate user interaction: one bounded `copyinstr`.

**Why the bound is a proven exact fit.** The zone comes from a `uma_zcreate`-shaped
call in the NAMEI module:
```
ffffffff80802950  488d3d96a5db00     lea  rdi,[rip+0xdba596]  ; "NAMEI"  (0xffffffff815bceed)
ffffffff80802957  be00040000         mov  esi,0x400           ; *** item size = 0x400 ***
ffffffff80802971  e85a11e4ff         call 0xffffffff80643ad0  ; uma_zcreate(...)
ffffffff80802991  48890548ec1003     mov  [rip+0x310ec48],rax ; -> 0xffffffff839115e0
```
and the handler loads exactly that global at `80ce1c8d` (`0x80ce1c94+0x2c2f94c =
0xffffffff839115e0`) and frees back to it at `80ce1da8` (`0x80ce1daf+0x2c2f831 =
0xffffffff839115e0`). `copyinstr(n=0x400)` writes at most `0x400` bytes including the
terminator, so the destination is exactly large enough. **PROVEN** (zone string, size,
and global identity), **PROVEN** (copy bound). No user length exists to abuse.

**What happens past the copy (INFERRED identification, PROVEN control flow).** The
kernel copy of the path is handed to a 9-argument `NDINIT_ALL`-shaped call with
`segflg = 1 (UIO_SYSSPACE)`, `dirfd = AT_FDCWD (-100)`, `op = 0`:
```
80ce1ceb  ba44010000         mov  edx,0x144
80ce1cf2  b901000000         mov  ecx,1
80ce1cf7  4d89f0             mov  r8,r14               ; name = kbuf
80ce1cfa  41b99cffffff       mov  r9d,0xffffff9c       ; AT_FDCWD
80ce1d03  53                 push rbx                  ; td
80ce1d08  e8230ab2ff         call 0xffffffff80802730   ; NDINIT_ALL-shaped
80ce1d14  e847efb1ff         call 0xffffffff80800c60   ; namei(nd) -> eax
80ce1d2b  e8a00ab2ff         call 0xffffffff808027d0   ; NDFREE(nd, 0xc)
```
then a vnode-type test and a vnode-ref release:
```
80ce1d19  4c8ba548ffffff     mov  r12,[rbp-0xb8]       ; nd+0x60 (ni_vp, INFERRED)
80ce1d35  4183bc24d401000001 cmp  dword [r12+0x1d4],1  ; v_type == VREG (INFERRED)
80ce1d3e  41bd16000000       mov  r13d,0x16            ; EINVAL
80ce1d44  755a               jne  0xffffffff80ce1da0
...
80ce1da0  4c89e7             mov  rdi,r12
80ce1da3  e89810a7ff         call 0xffffffff80752e40   ; vrele(vp)
```
A `rw` write lock is taken on a per-object lock (`809e30f0` at `80ce1e17` =
`rw_wlock`), the path is passed to `0xffffffff8083c340` at `80ce1e63` together with
`cred->td_ucred`, and the result is unlocked (`8083c0d0` at `80ce1e6e`).

**The only refusal that looks like a gate is at the very end, after everything:**
```
80ce1eeb  498bbf40010000     mov  rdi,[r15+0x140]    ; td->td_ucred
80ce1ef9  4883c758           add  rdi,0x58           ; cred+0x58 (authid blob)
80ce1efd  e88efcb2ff         call 0xffffffff80811b90 ; fill/validate 0x88 struct
80ce1f02  41bd01000000       mov  r13d,1             ; *** EPERM ***
80ce1f08  85c0               test eax,eax
80ce1f0a  0f85a9feffff       jne  0xffffffff80ce1db9 ; -> return 1
```
`0xffffffff80811b90` compares `[cred+0x58]` against `0x4800000000000010` and
`0x4800000000000007`, and also accepts the payload bit `0x4000000`
(`80811c0d f6471701  test byte [rdi+0x17],1`); anything else returns `-1`
(`80811c62 b8ffffffff mov eax,-1`) -> handler returns **EPERM (1)**.
That routine **writes all 17 qwords of the 0x88 output** (`80811ba3…80811c78`, offsets
0,8,0x10,0x18,0x20,0x28,0x30,0x38,0x40,0x48,0x50,0x58,0x60,0x68,0x70,0x78,0x80),
which is why the path-derived fill it overwrites cannot leak to userland.

**Post-gate sinks:** `copyinstr` (bounded, `80ce1cc5`), `copyout(0x88)` to `uap[1]`
only on the success path (`80ce1f20 488b5808 mov rbx,[rax+8]`, `80ce1f39 ba88000000
mov edx,0x88`, `80ce1f41 e8baee77ff call 0xffffffff80460e00`), one
`uma_zalloc`/`uma_zfree` pair of the same zone. **No `free` of anything that is later
used** (the only `free` is `uma_zfree(zone,kbuf)` at `80ce1db4`/`80ce1edd` on paths
that no longer read `kbuf`). **Verdict: bounded.**

**Errnos:** `EFAULT` (from `copyinstr`), `ENOENT` 2 / other namei errors, `EINVAL
0x16` if the resolved object is not a type-1 (regular) file, `EPERM` 1 if the caller's
authid blob is not one of the accepted forms.

**14.22 counterpart:** `0xffffffff80ce41f0` (same size 757). Identical body (§2.1).

---

### 1.2 syscall 484 — `cpuset` — handler `0xffffffff80a4be10`

Extent `0xffffffff80a4be10..0xffffffff80a4bf69` (size 345 = `0x159`).

**Argument layout:** narg 1. `uap[0]` (+0x00) is a **user pointer**; the handler's only
use of it is a 4-byte `copyout` destination.

**First gate: bit-62 on the credential.**
```
ffffffff80a4be21  488bbf40010000     mov  rdi,[rdi+0x140]     ; td->td_ucred
ffffffff80a4be2b  e8f050dcff         call 0xffffffff80810f20  ; bit-62
ffffffff80a4be30  85c0               test eax,eax
ffffffff80a4be32  0f84b5000000       je   0xffffffff80a4beed
...
ffffffff80a4beed  41bc4e000000       mov  r12d,0x4e           ; *** ENOSYS ***
```
Note the errno: **ENOSYS 0x4e**, not EPERM.

**User pointer before gate? No.** `uap[0]` is not even loaded until
`80a4bf05 4d8b36 mov r14,[r14]`, long after the gate.

**Post-gate path (all kernel data):** walks the thread's cpuset list
(`80a4be4e 498b4760 mov rax,[r15+0x60]`, refcount bump `80a4be72 f083430801 lock add
dword [rbx+8],1`), takes a lock (`806d01a0` at `80a4be49`, `806cfe20` at `80a4be84`),
looks up an id (`80c202d0` at `80a4be90`; `-1` -> `41bc17000000 mov r12d,0x17` =
ENFILE at `80a4bef5`), builds a temporary object with
`80a4beab e8c083bfff call 0xffffffff80644270 ; uma_zalloc` and `80a4b710` at
`80a4bebf`, then
```
ffffffff80a4bf26  ba04000000         mov  edx,4
ffffffff80a4bf31  e8ca4ea1ff         call 0xffffffff80460e00  ; copyout(obj+0x10, uap[0], 4)
ffffffff80a4bf44  e8d7f9ffff         call 0xffffffff80a4b920
ffffffff80a4bf52  e8d9ebffff         call 0xffffffff80a4ab30  ; refcount dec / dtor
```
`0x80a4ab30` is a `lock cmpxchg` refcount drop (`80a4ab48 f00fb14b08 lock cmpxchg
dword [rbx+8],ecx`), so the temporary object is released exactly once on each path
(`uma_zfree` at `80a4bee6` is on the *error* path only, and `rbx` there is still the
original cpuset). No length, no user-controlled index, no free-then-use.
**Verdict: gated (and bounded).**

**14.22 counterpart:** `0xffffffff80a4c8a0` (size 345). Identical body.

---

### 1.3 syscall 709 — `streamwrite` — handler `0xffffffff80eb1cb0`

Extent `0xffffffff80eb1cb0..0xffffffff80eb1e5d` (size 429 = `0x1ad`); frame
`sub rsp,0x60`, canary at `rbp-0x28`, buffer `rbp-0x70`.

**Argument layout**

| slot | offset | use |
|---|---|---|
| uap[0] | +0x00 | u32 command (`1..0x16`; everything else -> ENOSYS) |
| uap[1] | +0x08 | u32 handle (used only inside cmd 1/17..22 handlers) |
| uap[2] | +0x10 | u64 **length** — clamped to `1..0x40` |
| uap[3] | +0x18 | **user pointer** — payload source |

narg 4.

**First gate: app-manager context presence.**
```
ffffffff80eb1cc9  488d758c           lea  rsi,[rbp-0x74]      ; &appid
ffffffff80eb1cde  488b7808           mov  rdi,[rax+8]         ; curproc
ffffffff80eb1ce2  e84948d5ff         call 0xffffffff80c06530
ffffffff80eb1ce7  85c0               test eax,eax
ffffffff80eb1ce9  7564               jne  0xffffffff80eb1d4f    ; -> return eax
```
`0xffffffff80c06530` PROVEN:
```
80c06530  b802000000         mov  eax,2           ; *** ENOENT ***
80c06535  4885ff             test rdi,rdi
80c06538  7420               je   0xffffffff80c0655a
80c0653a  488b8f78050000     mov  rcx,[rdi+0x578] ; proc->appmgr
80c06541  4885c9             test rcx,rcx
80c06544  7414               je   0xffffffff80c0655a
80c06546  31c0               xor  eax,eax
80c06551  8b8918010000       mov  ecx,[rcx+0x118] ; appid
80c06557  890e               mov  [rsi],ecx
```
So absence of `proc+0x578` returns **2 (ENOENT)** — the earlier note that this is
EPERM is wrong at instruction level. probe134 already proved `proc+0x578 != 0` for
WebContent, so this gate does not fire.

**Second check: appid category (EINVAL 0x16).**
```
80eb1ceb  8b458c             mov  eax,[rbp-0x74]
80eb1cee  8d88000000ff       lea  ecx,[rax-0x1000000]
80eb1cf4  81f9000001ff       cmp  ecx,0xff010000
80eb1cfa  0f93c1             setae cl
80eb1cfd  250000ff00         and  eax,0xff0000
80eb1d02  3d00000100         cmp  eax,0x10000
80eb1d07  b816000000         mov  eax,0x16
80eb1d0c  0f95c2             setne dl
80eb1d0f  84d1               test cl,dl
80eb1d11  753c               jne  0xffffffff80eb1d4f    ; -> EINVAL
```
(PROVEN control flow; the accepted appid set is "≥ 0x1000000 below 0x100010000 **or**
bits 16..23 == 0x01", so `0x10300` — the appid recorded elsewhere for WebContent —
**fails** this check and the call returns 0x16. INFERRED for `0x10300`.)

**Third check: length clamp 1..0x40.**
```
80eb1d13  4c8b7310           mov  r14,[rbx+0x10]      ; uap[2] = len
80eb1d17  498d4eff           lea  rcx,[r14-1]
80eb1d1b  4883f93f           cmp  rcx,0x3f
80eb1d1f  772e               ja   0xffffffff80eb1d4f    ; EINVAL
```
then the only `copyin` in the function:
```
80eb1d21  4c8b7b18           mov  r15,[rbx+0x18]      ; uap[3] = user data ptr
80eb1d3c  488d7590           lea  rsi,[rbp-0x70]      ; dst
80eb1d43  4c89f2             mov  rdx,r14             ; 1..0x40
80eb1d46  e865f15aff         call 0xffffffff80460eb0  ; copyin
```
`rbp-0x70..rbp-0x30` is `0x40` bytes and the canary is at `rbp-0x28` (checked at
`80eb1d53`), so `len ≤ 0x40` is an exact fit.

**Command dispatch after the copy.**
```
80eb1d6a  8b0b               mov  ecx,[rbx]           ; cmd
80eb1d6c  b84e000000         mov  eax,0x4e            ; ENOSYS
80eb1d71  ffc9               dec  ecx
80eb1d73  83f915             cmp  ecx,0x15
80eb1d76  77d7               ja   0xffffffff80eb1d4f    ; cmd 0 or >0x16 -> 0x4e
80eb1d78  488d15d16add00     lea  rdx,[rip+0xdd6ad1]  ; table @0xffffffff81c88850
```
Decoding the 0x16-entry table (PROVEN): cmds **2..16 all point at `0x80eb1d4f`**, i.e.
they return ENOSYS 0x4e; only cmd 1 (len must be exactly `0x18`, target
`0x80eb1d88`), 17 (`8`, `0x80eb1dba`), 18 (`0x10`, `0x80eb1df6`), 19 (`8`,
`0x80eb1e16`), 20 (`0x28`, `0x80eb1e36`), 21 (`0x20`, `0x80eb1da1`) and 22 (`8`,
`0x80eb1dd4`) reach a body, and each re-checks its exact length with `cmp r14,imm; jne
0xffffffff80eb1d4f`. So the copyin length and every consumer's expected size are both
checked.

**User pointer before gate? No** — `uap[2]` and `uap[3]` are loaded at `80eb1d13` /
`80eb1d21`, after all three checks.

**Post-gate sinks:** one `copyin` (≤0x40 into a 0x40 stack buffer); no
malloc/free/uma/msleep in the whole body. **Verdict: bounded.**

**14.22 counterpart:** `0xffffffff80eb5400` (size 429). Identical body.

---

### 1.4 syscall 465 — `aio_fsync` — handler `0xffffffff80da74c0`

Extent `0xffffffff80da74c0..0xffffffff80da7519` (size 89 = `0x59`). Tiny.

**Argument layout**

| slot | offset | use |
|---|---|---|
| uap[0] | +0x00 | u32 op — must be `0x80` (O_SYNC) |
| uap[1] | +0x08 | **user pointer** — `struct aiocb *` |

narg 2.

**First gate: `cap_check(td, 0x2ab)`.**
```
ffffffff80da74ca  beab020000         mov  esi,0x2ab
ffffffff80da74d2  e8f9ddf5ff         call 0xffffffff80d052d0   ; cap_check(td,0x2ab)
ffffffff80da74d7  85c0               test eax,eax
ffffffff80da74d9  7539               jne  0xffffffff80da7514    ; -> return eax
```
The failure value is `cap_check`'s own return, which §1.0 proves is **1 (EPERM)** for
a credential without the Sony cap and without bit-62.

**Then** the op check and the aiocb pointer are read:
```
ffffffff80da74db  41813e80000000     cmp  dword [r14],0x80     ; uap[0]
ffffffff80da74e2  b816000000         mov  eax,0x16             ; EINVAL
ffffffff80da74e7  752b               jne  0xffffffff80da7514
ffffffff80da74e9  488b7b08           mov  rdi,[rbx+8]          ; td->td_proc
ffffffff80da74ed  4d8b7608           mov  r14,[r14+8]          ; uap[1] = aiocb
ffffffff80da74f1  4883bf9003000000   cmp  qword [rdi+0x390],0  ; p_aioinfo
ffffffff80da74fb  e8f0d9ffff         call 0xffffffff80da4ef0   ; lazy aio_init
ffffffff80da7506  ba03000000         mov  edx,3                ; AIO_FSYNC op
ffffffff80da750f  e9ece2ffff         jmp  0xffffffff80da5800   ; shared AIO engine
```
**User pointer before gate? No.** The user aiocb is not dereferenced until after the
gate; inside `0xffffffff80da5800` all touches of it are through the fault-safe wrappers
`0x80477900`/`0x80477908` (which add 0x38/0x40 and tail-jump to `0xffffffff80461350`
= `stac; mov [rdi],rsi; clac` with a `0x7ffffffffff8` user-range check at
`80461375 4839c7 cmp rdi,rax`) and one `uma_zalloc`/`uma_zfree` pair
(`80da5907`/`80da597c`, `80da59e3`, `80da5b4d`, `80da5d5a`) with no user length.
**Verdict: gated.** No length argument exists.

**14.22 counterpart:** `0xffffffff80da9c20` (size 89), identical body, cap_check at
`0xffffffff80d079b0` (identical `mov rdi,[rdi+0x140]; jmp`). No delta.

---

### 1.5 syscall 359 — `aio_waitcomplete` — handler `0xffffffff80da7170`

Extent `0xffffffff80da7170..0xffffffff80da74b3` (size 835 = `0x343`); canary
`rbp-0x30`, frame `sub rsp,0x58`.

**Argument layout**

| slot | offset | use |
|---|---|---|
| uap[0] | +0x00 | **user pointer** — `struct aiocb **` (result out) |
| uap[1] | +0x08 | **user pointer** — `struct timespec *` (may be NULL) |

narg 2.

**First gate: `cap_check(td, 0x2ab)` -> EPERM 1.**
```
ffffffff80da718b  beab020000         mov  esi,0x2ab
ffffffff80da719a  e831e1f5ff         call 0xffffffff80d052d0
ffffffff80da719f  85c0               test eax,eax
ffffffff80da71a1  0f8587020000       jne  0xffffffff80da742e    ; -> return eax = 1
```
**User pointer before gate? No.** `uap[1]` is loaded at
`80da71a7 4d8b6708 mov r12,[r15+8]` and only copied in if non-NULL:
```
80da71cb  ba10000000         mov  edx,0x10
80da71d0  4c89e7             mov  rdi,r12
80da71d6  e8d59c6bff         call 0xffffffff80460eb0   ; copyin(ts, rbp-0x50, 0x10)
```
`uap[0]` (`80da71e8 498b3f mov rdi,[r15]`) is not touched until after that.

**Post-gate sinks (PROVEN addresses):**
* `copyin` of 16 bytes into `rbp-0x50..rbp-0x40` (frame is 0x58, canary at `rbp-0x30`).
* timeout sanitation: `80da72fb 4881faffc99a3b cmp rdx,0x3b9ac9ff` (tv_nsec) and
  `0xffffffff808c8400` at `80da731f` (tv_sec ≥ 0, tv_usec ≤ 0xf423f) — `EINVAL 0x16`.
* `mtx_lock` on the AIO request mutex `80da7275`, `msleep` at `80da72d3` with a
  caller-derived timeout and stack `0x100`, `mtx_unlock` at `80da739c`/`80da741f`.
* `0xffffffff80da7a90` at `80da738d` (acb refcount/queue bookkeeping).
* three writes into *user* memory, all via the range-checked `suword`:
  `80da73b6 e825aa6cff call 0xffffffff80471de0` (`suword64(*iocbp, acbptr)`),
  `80da73e3 e820056dff call 0xffffffff80477908` (`suword32/64(acb+0x40, …)`),
  `80da7406 e8f5046dff call 0xffffffff80477900` (`suword(acb+0x38, …)`).
* the completed acb itself comes from the kernel list (`80da7290 498b7e50 mov
  rdi,[r14+0x50]`), never from a user pointer, and is not freed in this handler.

**Verdict: gated**, and the post-gate code is the already-audited AIO engine
(`subagent_aio_fresh_lifetime.md`, `subagent_uaf_vm_aio.md`). No user length (the
timespec is a fixed 16-byte struct); the only user-derived scalar is the sleep
duration, bounded by the timeval validity checks.

**14.22 counterpart:** `0xffffffff80da98d0` (size 835), identical body. No delta.

---

### 1.6 syscall 568 — `budget_create` — handler `0xffffffff807af590`

Extent `0xffffffff807af590..0xffffffff807af93a` (size 938 = `0x3aa`); canary
`rbp-0x30`.

**Argument layout**

| slot | offset | use |
|---|---|---|
| uap[0] | +0x00 | **user pointer** — name string (max 31 chars + NUL) |
| uap[1] | +0x08 | u32 budget type, must be `≤ 4` |
| uap[2] | +0x10 | **user pointer** — descriptor array (`count × 0x18`) |
| uap[3] | +0x18 | u32 count, must be `≤ 0xe` |
| uap[4] | +0x20 | **user pointer** — out array (`count × 0x18`), `copyout` |

narg 5.

**First gate: bit-62 -> ENOSYS 0x4e.**
```
ffffffff807af5b6  488bbf40010000     mov  rdi,[rdi+0x140]     ; cred
ffffffff807af5bd  e85e190600         call 0xffffffff80810f20
ffffffff807af5c2  85c0               test eax,eax
ffffffff807af5c4  743d               je   0xffffffff807af603
ffffffff807af603  41bf4e000000       mov  r15d,0x4e           ; *** ENOSYS ***
```
**All uap reads are after that**: type `807af5c6 41837c240804 cmp dword [r12+8],4`,
count `807af5d4 41837c24180e cmp dword [r12+0x18],0xe`, name pointer
`807af5dc 49833c2400 cmp qword [r12],0`, all failing with `r15d = 0x16`:
```
807af5cc  41bf16000000       mov  r15d,0x16
807af5d2  7735               ja   0xffffffff807af609
```
**Authid exception:** `807af5ea e8715eccff call 0xffffffff80475460` (-> authid
predicate `0xffffffff808110e0`); if the credential *is* authid
`0x4800000000000010` the handler **fakes success** and never allocates:
```
807af5f3  49c78608040000addeff7f mov qword [r14+0x408],0x7fffdead
807af5fe  4531ff             xor  r15d,r15d
```

**Post-gate sinks (all sizes fixed or clamped):**
```
807af63a  e8811e6800         call 0xffffffff80e314c0   ; malloc(0x20)
807af65d  ba20000000         mov  edx,0x20
807af66a  e8c11ecbff         call 0xffffffff80461530   ; copyinstr(uap[0], buf, 0x20)
807af6bd  e8fe1d6800         call 0xffffffff80e314c0   ; malloc(count*0x18)  <= 0x150
807af6da  e861020000         call 0xffffffff807af940   ; copyin(uap[2], buf, count*0x18)
807af72e  e88d1d6800         call 0xffffffff80e314c0   ; malloc(count*0x18)
807af746  e845020000         call 0xffffffff807af990   ; sort/validate
807af7ee  e8cd030000         call 0xffffffff807afbc0   ; copyout(uap[4], buf, count*0x18)
807af840  e8db27dfff         call 0xffffffff805a2020   ; id_alloc
807af8af  e86c2cdfff         call 0xffffffff805a2520   ; id_install
807af8c8  e8a31e6800         call 0xffffffff80e31770   ; free(first array)
```
`0x807af940` is a copyin wrapper and `0x807afbc0` a copyout wrapper — both are the
standard Sony shape (`mov rdi,[gs:0]`, `lea rsi,"copyin"`/`"copyout"`, annotation call
`0x80e46cc0`, then tail-jump to `0x80460eb0`/`0x80460e00`). PROVEN (wrapper bodies),
INFERRED (labels).

**Free-then-use?** No. The four buffers (`name`, first array, budget object, sorted
second array) are freed exactly once per failure path, and on success only the first
array is freed while the sorted array is stored into the object (`807af88c 48894308 mov
[rbx+8],rax`). The error path at `807af7f9…807af829` frees the new array, then
jumps back into `807af6f0` with `rdi` pre-loaded from `[rbp-0x58]` so the first array
(not the new one) is freed next — no double free.

**Verdict: gated** (and bounded past the gate: count ≤ 14, name ≤ 31 chars).

**14.22 counterpart:** `0xffffffff807afd20` (size 938), identical body. No delta.

---

### 1.7 syscall 704 — `apr_ctrl` — handler `0xffffffff8084df60`

Extent `0xffffffff8084df60..0xffffffff8084e7fc` (size 2204 = `0x89c`); canary
`rbp-0x28`.

**Argument layout**

| slot | offset | use |
|---|---|---|
| uap[0] | +0x00 | u32 command, `1..0x32` (others -> EINVAL) |
| uap[1] | +0x08 | **user pointer** — in/out buffer |
| uap[2] | +0x10 | u64 input length — must equal a per-command constant |
| uap[3] | +0x18 | must be 0 (qword test) |
| uap[4] | +0x20 | must be 0 (dword test) |

narg 5.

**First gate: bit-62 -> EPERM 1 (not ENOSYS).**
```
ffffffff8084df81  488bbf40010000     mov  rdi,[rdi+0x140]
ffffffff8084df88  e8932ffcff         call 0xffffffff80810f20
ffffffff8084df8d  85c0               test eax,eax
ffffffff8084df8f  0f8491000000       je   0xffffffff8084e026
ffffffff8084e026  b801000000         mov  eax,1               ; *** EPERM ***
```
**Then** `uap[3]==0` / `uap[4]==0` (`8084df95 49837e1800 cmp qword [r14+0x18],0`,
`8084dfa5 41837e2000 cmp dword [r14+0x20],0`, `eax=0x16`), then cmd:
```
8084dfac  418b16             mov  edx,[r14]
8084dfb4  ffca               dec  edx
8084dfb6  83fa31             cmp  edx,0x31
8084dfb9  7770               ja   0xffffffff8084e02b    ; EINVAL
```
**User pointer before gate? No.** `uap[1]`/`uap[2]` are only *loaded* into
`rbx`/`rcx` at `8084dfc2`/`8084dfc6`, after the gate, and are dereferenced only inside
each command's `copyin`.

**Per-command dispatch (PROVEN, table at `0xffffffff8195b5ec`):** cmds 1,3 -> `cmp
rcx,0x20`; 2,4 -> `0x8`; 5,9,0x0a,0x0b,0x0f -> `0x10`; 6 -> `0x28`; 0x0e -> `0x20`;
0x31 -> `0x10`; 0x32 -> `0x28`; 7 and 8 take no buffer; 0x10..0x30 fall straight to the
epilogue with `eax = 0x16` (EINVAL). Every path does `cmp rcx,imm; jne <EINVAL>`
**before** its `copyin`.

**Cmd 0x32 (the known H2):**
```
8084e42b  e8802ac1ff         call 0xffffffff80460eb0   ; copyin(uap[1], &local_50, 0x28)
8084e438  448b75c0           mov  r14d,[rbp-0x40]      ; N = struct+0x10 (32-bit, user)
8084e445  4d85f6             test r14,r14 ; je -> return 0
8084e44e  49c1e604           shl  r14,4                ; N*16
8084e461  e85a305e00         call 0xffffffff80e314c0   ; malloc(N*16, M_WAITOK|M_ZERO = 0x102)
8084e473  e8c8110100         call 0xffffffff8085f640   ; copyin(ptr, buf, N*16)
8084e719  e8a283f6ff         call 0xffffffff807b6ac0   ; descriptor store
8084e78d  e82e2d5e00         call 0xffffffff80e314c0   ; malloc(m*0x18, M_WAITOK|M_ZERO)
8084e7d9  e832c10000         call 0xffffffff8085a910   ; copyout(out, user, m*0x18)
8084e7eb  e8802f5e00         call 0xffffffff80e31770   ; free(out)
8084e766  e805305e00         call 0xffffffff80e31770   ; free(buf)
```
The one place a user count could overflow a heap object is the `m` used for the second
allocation. It is capped to `N` inside the descriptor store, PROVEN:
```
ffffffff807b6c41  8b45c0             mov  eax,[rbp-0x40]      ; N
ffffffff807b6c44  4c89fb             mov  rbx,r15             ; matches
ffffffff807b6c4e  39d8               cmp  eax,ebx
ffffffff807b6c50  0f42d8             cmovb ebx,eax            ; m = min(matches, N)
```
so `m ≤ N`, `malloc(m*0x18)` then gets `m` entries written and `m*0x18` copied out —
in bounds. What remains is the unbounded `M_WAITOK|M_ZERO` of up to ~64 GiB plus a
multi-GiB `copyin`: an unrecoverable OOM/hang, not memory corruption. This is the
already-recorded H2 in `subagent_remaining_syscalls.md` §2.5 and it is behind bit-62.

**Verdict: gated** (latent OOM only).

**14.22 counterpart:** `0xffffffff8084efd0` (size 2204), identical body. No delta.

---

### 1.8 syscall 722 — `workspace_ctrl` — handler `0xffffffff8085bbd0`

Extent `0xffffffff8085bbd0..0xffffffff8085e155` (size 9605 = `0x2585`); canary
`rbp-0x30`, frame `sub rsp,0x1b8`.

**Argument layout:** identical shape to `apr_ctrl` — `uap[0]` cmd, `uap[1]` user
buffer pointer, `uap[2]` exact length, `uap[3]` and `uap[4]` must be 0. narg 5.

**First gate: boot mode (devkit/testkit) -> EPERM 1.**
```
ffffffff8085bbf8  e8c3154d00         call 0xffffffff80d2d1c0   ; boot_mode == 2 ?
ffffffff8085bbfd  85c0               test eax,eax
ffffffff8085bbff  750d               jne  0xffffffff8085bc0e
ffffffff8085bc01  e8da154d00         call 0xffffffff80d2d1e0   ; boot_mode == 3 || 4 ?
ffffffff8085bc06  85c0               test eax,eax
ffffffff8085bc08  0f848f000000       je   0xffffffff8085bc9d
...
ffffffff8085bcbe  b801000000         mov  eax,1                ; *** EPERM ***
```
The predicates are PROVEN trivial:
```
80d2d1c0  8b0d42e9de00  mov ecx,[rip+0xdee942] ; global boot mode
80d2d1cc  83f902        cmp ecx,2
80d2d1cf  0f94c0        sete al

80d2d1e0  8b0d22e9de00  mov ecx,[rip+0xdee922]
80d2d1ea  b801000000    mov eax,1
80d2d1ef  83f903        cmp ecx,3 ; je -> return 1
80d2d1f4  8b0d12e9de00  mov ecx,[rip+0xdee912]
80d2d1fa  31c0          xor eax,eax
80d2d1fc  83f904        cmp ecx,4 ; sete al
```
Retail is none of {2,3,4}, so this is dead on a normal console (same predicate family
as `dl_get_info_2` 717). `0x80d2d230` (==4) additionally gates the `0x7fff0001`
command at `8085bcd4`.

**Then** `uap[3]==0`, `uap[4]==0` (EINVAL 0x16), cmd `1..0xe`:
```
8085bc29  418b0f             mov  ecx,[r15]
8085bc2c  8d41ff             lea  eax,[rcx-1]
8085bc2f  83f80d             cmp  eax,0xd
8085bc32  0f8790000000       ja   0xffffffff8085bcc8    ; -> 0x7fff0001 or EINVAL
8085bc3f  4d8b6708           mov  r12,[r15+8]          ; uap[1]  (after gate)
8085bc43  498b4f10           mov  rcx,[r15+0x10]       ; uap[2]
```
Unknown commands land on `0xffffffff8085c891 b816000000 mov eax,0x16` (EINVAL).

**Every command length-checks before copying (PROVEN, table at
`0xffffffff8195b7bc`):** cmd 1 `4`, 2 `0x10`, 3 `0x10`, 4 `0x20`, 5 `0x30`, 6 `0x28`,
7 `0x18`, 8 `0x10`, 9 `8`, 0xa `0x18`, 0xb `0x20`, 0xc `8`, 0xd `0x10`, 0xe `0x18`;
each entry contains (cmd 0xd after a leading `mov qword [rbp-0x120],0`) a
`cmp rcx,imm; jne <EINVAL>` **before** its fixed-size `copyin` into
`rbp-0x1b8`/`rbp-0x158`/`rbp-0x180`/`rbp-0x118`. The only variable-length allocation
is the cmd-1 count path, which is clamped to `1..0x400`:
```
8085be14  8d8ffffbffff       lea  ecx,[rdi-0x401]
8085be1a  81f900fcffff       cmp  ecx,0xfffffc00
8085be20  0f82700a0000       jb   0xffffffff8085c896       ; EINVAL
8085be3b  48c1e703           shl  rdi,3
8085be4b  e870565d00         call 0xffffffff80e314c0        ; malloc(count*8)
8085be73  49c1e503           shl  r13,3
8085be85  e82650c0ff         call 0xffffffff80460eb0        ; copyin(count*8)
```
and the string path is `malloc(0x400)` + `copyinstr(0x400)`:
```
8085bfd1  bf00040000         mov  edi,0x400
8085bfdb  e8e0545d00         call 0xffffffff80e314c0        ; malloc(0x400)
8085c004  ba00040000         mov  edx,0x400
8085c011  e81a55c0ff         call 0xffffffff80461530        ; copyinstr(buf, 0x400)
```
Free sites: `8085d553` and `8085de3f` (`call 0xffffffff80e31770`), each on a buffer
allocated in the same command. I did not do a full lifetime audit of all 1898
instructions; the gate makes that unnecessary for this task
(**INFERRED**: bounded; **PROVEN**: gate, per-command length checks, the two clamps).

**Verdict: gated** (devkit/testkit only).

**14.22 counterpart:** `0xffffffff8085cc40` (size 9605), identical body. No delta.

---

## 2. 14.22 cross-check

### 2.1 Delta method and result

For each pair I disassembled the whole function in both images from the Ghidra entry
using its size, normalised rip-relative operands to `RIP` and call/jmp targets to `TGT`,
and compared the resulting sequences. Then, for every remaining difference, I checked
that both instructions are direct branches whose targets differ by **exactly** the
function's address delta (which is what a pure relocation/layout shift produces).

| syscall | 14.00 handler | 14.22 handler | size | insns | diffs | non-target-delta diffs |
|---|---|---|---|---:|---:|---:|---:|
| 607 get_self_auth_info | `80ce1c60` | `80ce41f0` | 757 | 172 | 10 | **0** |
| 484 cpuset | `80a4be10` | `80a4c8a0` | 345 | 96 | 6 | **0** |
| 709 streamwrite | `80eb1cb0` | `80eb5400` | 429 | 113 | 13 | **0** |
| 465 aio_fsync | `80da74c0` | `80da9c20` | 89 | 29 | 3 | **0** |
| 359 aio_waitcomplete | `80da7170` | `80da98d0` | 835 | 195 | 16 | **0** |
| 568 budget_create | `807af590` | `807afd20` | 938 | 229 | 12 | **0** |
| 704 apr_ctrl | `8084df60` | `8084efd0` | 2204 | 493 | 42 | **0** |
| 722 workspace_ctrl | `8085bbd0` | `8085cc40` | 9605 | 1898 | 135 | **0** |

Helper relocations confirm the same functions: bit-62 `80810f20` -> `80811680`
(identical body incl. `48c1e83e shr 0x3e`), `cap_check` `80d052d0` -> `80d079b0`
(identical `488bbf40010000 mov rdi,[rdi+0x140]; jmp`), boot-mode predicates
`80d2d1c0/80d2d1e0` -> `80d2f920/80d2f940` (identical bodies, same `cmp ecx,2/3/4`
immediates).

**Conclusion: no gate, bound or errno changed between 14.00 and 14.22 in any of the
eight.** PROVEN at instruction level (not sampled).

### 2.2 Table

| syscall | first gate | errno on fail | user ptr before gate? | post-gate sinks | verdict |
|---|---|---|---|---|---|
| 607 `get_self_auth_info` | **none** (copyinstr is the first operation) | EPERM 1 (authid blob) / EINVAL 0x16 (not type-1 file) / namei errno (ENOENT 2) | **YES** — `mov r12,[rsi]` @`80ce1c94`, `copyinstr` @`80ce1cc5` | `copyinstr ≤0x400` into a `0x400` NAMEI-zone item; `copyout 0x88` @`80ce1f41`; uma zalloc/zfree | **bounded** |
| 484 `cpuset` | bit-62 @`80a4be2b` | **ENOSYS 0x4e** | no | uma_zalloc/zfree; `copyout 4` @`80a4bf31` (uap[0]) | **gated** |
| 709 `streamwrite` | appmgr ctx @`80eb1ce2` | **ENOENT 2** (ctx) / EINVAL 0x16 (appid, len) / ENOSYS 0x4e (cmd) | no | `copyin ≤0x40` @`80eb1d46` into 0x40 stack buf; 7 length-checked cmd bodies | **bounded** |
| 465 `aio_fsync` | `cap_check(td,0x2ab)` @`80da74d2` | **EPERM 1** | no | suword into aiocb @`80da58xx`; AIO engine allocs | **gated** |
| 359 `aio_waitcomplete` | `cap_check(td,0x2ab)` @`80da719a` | **EPERM 1** | no | `copyin 0x10` @`80da71d6`; msleep @`80da72d3`; 3× suword | **gated** |
| 568 `budget_create` | bit-62 @`807af5bd` | **ENOSYS 0x4e** (EINVAL 0x16 for bad type/count/name) | no | `copyinstr 0x20` @`807af66a`; `copyin n*0x18` @`807af6da`; malloc/free; id_install | **gated** |
| 704 `apr_ctrl` | bit-62 @`8084df88` | **EPERM 1** (EINVAL 0x16 for args/cmd) | no | `copyin 0x28`; unbounded `malloc(N*16)` @`8084e461` + `copyin` @`8084e473` | **gated** (latent OOM) |
| 722 `workspace_ctrl` | boot mode @`8085bbf8`/`8085bc01` | **EPERM 1** (EINVAL 0x16 for args/cmd) | no | per-cmd exact `copyin`; `malloc(0x400)`+`copyinstr(0x400)` @`8085bfdb`/`8085c011` | **gated** |

---

## 3. probe552 safety on 14.00

The probe is one syscall per round; `getresuid` is the control that proves the harness
reaches the kernel. All addresses below are from §1.

| round call | what 14.00 actually does | safe? |
|---|---|---|
| `getresuid(...)` | known reachable control (probe551 class) | yes |
| `get_self_auth_info("/nonexistent_552", out)` | `copyinstr` of the path (`80ce1cc5`, ≤0x400) then `NDINIT_ALL`/`namei` of a kernel-space copy; the path does not exist, so it returns the namei errno (**ENOENT 2**) at the `jne 0x…1da8` path. `out` is not touched on that path (the `copyout` at `80ce1f41` only runs after the authid check returns 0). | **yes** — but pass a real writable 0x88-byte `out` anyway, in case the path ever resolves; nothing else is needed. Do **not** use a path that exists, or the handler will do a real open + vnode lock on it (still bounded, just noisier). |
| `cpuset(-1)` | bit-62 gate at `80a4be2b`; without bit-62 returns **0x4e (ENOSYS)** and never loads `uap[0]`. If bit-62 *were* set, `copyout(4)` to `(void*)-1` at `80a4bf31` is a fault-safe EFAULT. | **yes** |
| `streamwrite(0,0,0x10,buf)` | appmgr presence (`80eb1ce2`, ENOENT 2 if absent — probe134 proved it present), then the appid test (`80eb1ceb…80eb1d11`, EINVAL 0x16 for an appid like `0x10300`), then len `1..0x40` (`80eb1d17`), then `copyin 0x10` (`80eb1d46`) into a 0x40 stack buffer, then cmd 0 -> **0x4e (ENOSYS)** at `80eb1d76`. `buf` must be a readable 16 bytes; a bad pointer yields EFAULT from `copyin`. | **yes** |
| `budget_create(1,0,0,0,0)` | bit-62 gate (`807af5bd`, ENOSYS 0x4e). If it passed: type 0 ≤ 4, count 0 ≤ 0xe, name pointer `1` ≠ 0, then `malloc(0x20)` + `copyinstr(0x1, …, 0x20)` -> **EFAULT 0xe** + `free` (`807af680`). With `count = 0` the descriptor `copyin`/`copyout` are zero-length, so no user array is ever touched. | **yes** |
| `apr_ctrl(0,0,0,0,0)` | bit-62 gate (`8084df88`) -> **EPERM 1**; if it passed, `uap[3]=uap[4]=0` pass, cmd 0 fails `cmp edx,0x31` -> **EINVAL 0x16** at `8084dfb9`. Command `0x32` (the unbounded allocator) is unreachable. | **yes** |
| `workspace_ctrl(0,0,0,0,0)` | boot-mode gate (`8085bbf8`/`8085bc01`) -> **EPERM 1** on retail; if devkit, cmd 0 -> **EINVAL 0x16** (`8085c891`). No command body executes. | **yes** |
| `aio_fsync(0x80, aiocb)` | `cap_check(td,0x2ab)` (`80da74d2`) -> **EPERM 1**. Nothing reads `uap[0]`/`uap[1]` before that. If the cap were granted, op `0x80` is accepted and `0x80da5800(td, aiocb, 3)` only writes into the user aiocb through `suword`; pass a valid, mapped `struct aiocb`. | **yes** |
| `aio_waitcomplete(&aiocb, 0)` | `cap_check(td,0x2ab)` (`80da719a`) -> **EPERM 1**. `uap[1]=NULL` is explicitly allowed (`80da71ae je`). Nothing dereferences `&aiocb` before the gate. | **yes** |

**Nothing in the probe552 set must be changed.** Two interpretation notes:

1. **Do not read 0x4e as "syscall does not exist".** `cpuset`, `budget_create` and the
   `streamwrite` command dispatcher all return ENOSYS *after* their real gate, so a 0x4e
   is positive evidence the filter admitted the number and the handler ran.
2. **Do not read EPERM as "the filter blocked it".** For `apr_ctrl`, `workspace_ctrl`
   and both AIO calls, EPERM comes from the handler's own capability/boot check, so the
   number is admitted either way. The filter question is answered by *any* of
   {0x4e, 0x16, 2, EPERM-with-side-effects} rather than by success alone.

If the goal is to reach the largest amount of handler code with the least risk, the
ordering by "how far it gets" is: `get_self_auth_info` (falls through to `namei` and the
vnode/lock path) > `streamwrite` (reaches the `copyin` on a matching appid) >
`budget_create` (reaches the `copyinstr` on a non-fake authid) > everything else
(stops in the first few instructions).

---

## 4. Is any of the eight a real memory-safety candidate?

**No.** The reasons, in the order they would have to fail:

* **607** is the only ungated one and the only pre-gate user dereference, so it is the
  only one that even looks like a candidate. It is closed by two facts: (a) the
  `copyinstr` bound and the destination's UMA item size are both exactly `0x400`
  (PROVEN from the `uma_zcreate` at `0xffffffff80802957 be00040000 mov esi,0x400` and
  the zone-name string `"NAMEI"` at `0xffffffff815bceed`), and (b) no length is taken
  from `uap`, every other copy is fixed size, the output struct is fully rewritten
  before `copyout`, and there is no `free`. The residual oddity worth remembering is
  *reachability*, not safety: an arbitrary-path `namei` in a syscall the WebContent
  filter apparently allows. If a future build ever shrinks that zone or adds a
  user-controlled length here, it converts immediately.
* **704** is the only one with a user-controlled allocation size, and its allocator /
  copy size are always the same expression (`N*16`), with the second (`m*0x18`)
  provably capped at `N` (`807b6c50 0f42d8 cmovb ebx,eax`). It is an OOM/DoS, and it is
  bit-62-gated.
* **709** is double-bounded (appid + `len ∈ 1..0x40` + per-command exact length) and
  the stack buffer is exactly `0x40`.
* **568** clamps `count ≤ 0xe` and `copyinstr ≤ 0x20` into a `0x20` malloc.
* **484 / 465 / 359 / 722** never take a user length at all; their sinks are fixed-size
  copies and (in the AIO cases) range-checked `suword`s.

The `free+unlock` / `msleep` shapes that the full-sysent scan flagged for this set
(`subagent_full_sysent_reachability.md` §2: `0xffffffff80c21cb0`, `0xffffffff80edeb10`,
`0xffffffff807b9170`, …) all sit **behind** the gates above, which is why that report's
dispositions ("AIO cap 0x2ab, APR/stream/workspace cap-0x2b3-or-devkit") survive an
instruction-level read: the gates are the first thing in each handler, before any
object is touched.

---

## 5. PROVEN / INFERRED / HYPOTHESIS

**PROVEN (capstone, this pass):**
* All eight function extents, sizes and the fact that `uap[i]` is read at the stated
  offsets by the stated instructions.
* The first gate of each handler and its exact failure errno (0x4e vs 1 vs 2 vs 0x16),
  including `cap_check`'s internal bit-62 fallback returning `eax = 1`.
* `get_self_auth_info` has no credential gate; its first user-memory operation is
  `copyinstr` at `80ce1cc5` with `edx = 0x400`; the destination is the global zone at
  `0xffffffff839115e0`, created with item size `0x400` and name `"NAMEI"`.
* `0x80811b90` overwrites all 0x88 output bytes and returns `-1` unless
  `cred+0x58 ∈ {0x4800000000000010, 0x4800000000000007}` or bit `0x4000000` is set.
* `streamwrite`'s appmgr gate returns 2, its appid/len refusals return 0x16, its command
  table maps cmds 2..16 to the ENOSYS return and cmds 1/17..22 to exact-length bodies.
* `apr_ctrl`'s descriptor count is capped at `N` by `cmovb`; `budget_create`'s clamps.
* All eight are instruction-identical in 14.22 up to branch-target relocation.

**INFERRED:**
* `0x80802730` = `NDINIT_ALL`-shaped (9 args, `AT_FDCWD`, `segflg = UIO_SYSSPACE`),
  `0x80800c60` = `namei`, `0x808027d0(nd,0xc)` = `NDFREE`, `0x80752e40` = `vrele`,
  `[nd+0x60]` = `ni_vp`, `[vp+0x1d4]` = `v_type` — based on argument shape, constants
  and the reference release, not on symbols.
* WebContent's appid (`0x10300`) fails `streamwrite`'s category test, so that call is
  expected to return EINVAL rather than reach the `copyin`.
* `0x807af940`/`0x807afbc0`/`0x8085f640`/`0x8085a910` are copyin/copyout wrappers
  (standard thread + `"copyin"`/`"copyout"` string + `0x80460eb0`/`0x80460e00` tail).
* `workspace_ctrl` is fully bounded — I verified the gate, all 14 command length
  checks, and the two variable-length clamps, but did not walk all 1898 instructions
  for object lifetimes (the gate makes it moot for WebContent).

**HYPOTHESIS (recorded, not claimed):**
* The `get_self_auth_info` path argument reaching `namei` with no credential check is a
  *filter-policy* observation worth keeping: if the WebContent filter admits 607, a
  compromised renderer gets an arbitrary-path lookup (and a mount-level authinfo
  lookup keyed by that path) inside the kernel. Nothing in the current code makes that
  memory-unsafe, but it is the only one of the eight that gives userland a new kernel
  filesystem entry point.

---

## 6. Limitations

* Static only; no hardware. The "reachable through the WebContent filter" question is
  prior work's, not re-measured here.
* Indirect calls and ops-table dispatch inside `0xffffffff80da5800` (AIO) and
  `0xffffffff8083c340` (authinfo lookup) were followed only one level; both are inside
  already-audited families.
* `workspace_ctrl`'s 9605-byte body was audited at the gate + every copy/alloc/free
  site, not instruction-by-instruction for object lifetime.
