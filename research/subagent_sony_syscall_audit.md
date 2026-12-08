# Subagent audit — Sony syscall batch (evf / osem / ucontext / mmap2 / rdup / shm / sig)

**Target:** `dump/kernel_1400/kernel_1400.elf` (unslid, `TEXT_BASE 0xffffffff80210000`,
file offset = `VA - 0xffffffff80210000 + 0x10000`).
**Corpus:** `dump/sysent_1400.csv`, `dump/ghidra_out/syscalls/*.c` (Ghidra decompiles),
raw `objdump -D -b binary -m i386:x86-64 --adjust-vma=0xffffffff80200000` of the text
slice, `dump/kdisasm/_index.csv` for source-module names.
**Mode:** static only, deterministic (single-threaded) bugs only. No hardware, no commits.
**Date:** 2026-12-01.

All 27 requested numbers have a `libkernel_web` stub
(`document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js`), so the normal stub path
reaches them subject only to the per-number sandbox filter. `thr_set_ucontext` (635) is a
hard stub (`return 0x4e`).

---

## 0. Summary

| Rank | Surface | Handler | Bug class | Deterministic? | Exploit value | Confidence |
|---:|---|---|---|---|---|---|
| 1 | `shm_open` 482, `shm_unlink` 483 | `0xffffffff80a1c0d0`, `0xffffffff80a1c560` | **`strlcpy()` return value used as a length → unsigned wrap → unbounded `copyinstr` heap overflow (+ OOB read)** | yes (no race) | heap overflow in kernel heap / overflow into 0x400 `M_WAITOK` chunk | **high that the defect exists**, medium that WebContent can reach it (needs sandbox prefix ≥ 0x400) |
| 2 | `evf_*` 538–546, `osem_*` 549–556 | `0xffffffff80dd80a0…8870`, `0xffffffff80e3e930…ef70` | **3-bit generation in the per-process id table → deterministic stale-handle alias** after 8 slot reuses | yes | low (same-process only; no cross-family type confusion) | high (mechanism), low (impact) |
| 3 | `evf_clear` 545, `osem_trywait` 554 / `osem_cancel` 556 | `0xffffffff80dd87c0`, `0xffffffff80e3ee00`, `0xffffffff80e3ef70` | missing `0x1000` dead-bit test that `evf_set`/`evf_wait` perform | only with a concurrent delete, i.e. not standalone | n/a (hardening gap) | high (code fact), n/a (impact) |

Everything else in the batch is **clean** at handler level: `sigreturn` (417), `sigaction`
(416), `thr_get/suspend/resume_ucontext` (632–634), `mmap2` (725), `rdup` (603), and the
evf/osem lifetime/refcount discipline. The negative results are written out with
disassembly evidence in §3 so they can be checked without redoing the work.

---

## 1. (Rank 1) `shm_open` / `shm_unlink` — `strlcpy` return value reused as a size

**Handlers:** 482 → `0xffffffff80a1c0d0`, 483 → `0xffffffff80a1c560`
(module `sys/mp4/x86/kernel/modules/a53mm/a53mm_command.c`).

### 1.1 What the helper actually is

`FUN_ffffffff80b663f0` is `strlcpy(dst, src, size)` and, per the BSD contract, returns
**`strlen(src)`**, not the number of bytes copied. Disassembly of the truncation path:

```
ffffffff80b663fe:  xor    %ecx,%ecx            ; index = 0
ffffffff80b66400:  cmp    %rcx,%rdx
ffffffff80b66403:  je     0xffffffff80b6641a   ; index == size-1 -> truncate
...
ffffffff80b6641a:  movb   $0x0,(%rdi,%rcx,1)   ; dst[size-1] = '\0'
ffffffff80b6641e:  add    %rax,%rcx            ; rcx = src + (size-1)
ffffffff80b66421:  ... strlen loop from that point ...
ffffffff80b6643a:  not    %rax
ffffffff80b6643d:  add    %rcx,%rax            ; return strlen(src)
```

So on truncation it still returns the full source length (`> size-1`).

### 1.2 The defect

`shm_open` named path (`0xffffffff80a1c171…0xffffffff80a1c1c9`):

```
0xffffffff80a1c189: call   malloc(0x400, M_WAITOK)     -> pbVar10   (0x400-byte heap buf)
0xffffffff80a1c191: mov    0x140(%rbx),%rax            ; rbx = td, so [td+0x140] = cred*
0xffffffff80a1c198: mov    $0x220,%r13d
0xffffffff80a1c1a5: add    0x30(%rax),%r13            ; r13 = *(cred+0x30) + 0x220  = sandbox path
0xffffffff80a1c1ac: call   strcmp(r13, "")            ; empty path -> no prefix
0xffffffff80a1c1b9: mov    $0x400,%edx
0xffffffff80a1c1be: mov    %r15,%rdi                   ; dst = pbVar10
0xffffffff80a1c1c1: mov    %r13,%rsi                   ; src = sandbox path
0xffffffff80a1c1c4: call   0xffffffff80b663f0          ; strlcpy -> returns strlen(src)
0xffffffff80a1c1c9: ...                                  ; rax = lVar14
```

and then (matching Ghidra `sys1e2_shm_open.c:73`):

```c
uVar8 = copyinstr(lVar12, pbVar10 + lVar14, 0x400 - lVar14, 0);
```

There is **no clamp** of `lVar14` to `0x400`. If `strlen(prefix) >= 0x400`,
`0x400 - lVar14` wraps to ~2^64 and `copyinstr` copies an attacker-length string past the
end of the 0x400-byte `M_WAITOK` allocation, with attacker-controlled bytes. The very next
statement also does an OOB read:

```c
if (pbVar10[lVar14] == 0x2f)      /* reads 1 byte at/beyond the end of the 0x400 chunk */
```

`shm_unlink` has the identical construction at `0xffffffff80a1c560` (Ghidra
`sys1e3_shm_unlink.c:16,28`): same `strlcpy(pbVar4, *(cred+0x30)+0x220, 0x400)` then
`copyinstr(*param_2, pbVar4 + lVar6, 0x400 - lVar6, 0)`.

`td+0x140` is the credential pointer, confirmed independently: `getuid` (18,
`0xffffffff804b0ac0`) reads `[td+0x140]` then `+0x8`, and `geteuid` (19,
`0xffffffff804b0ae0`) reads `[td+0x140]` then `+0x4`. So the prefix is
`*(struct cred *)(td+0x140) + 0x30` → a per-credential sub-structure, `+0x220` being its
sandbox/jail path string.

### 1.3 Why it is deterministic

No lock, no second thread: the value returned by `strlcpy` is consumed immediately and the
wrap happens in a single expression. The trigger is a property of the credential's sandbox
path (`*(cred+0x30)+0x220`), which is fixed before the syscall.

### 1.4 The honest caveat (why this is not yet a top exploit)

`+0x220` is almost certainly an inline `char[MAXPATHLEN]` (0x400) jail/sandbox path copied
in with a terminating `strlcpy` somewhere else — in that case `strlen ≤ 0x3ff`,
`0x400 - lVar14 ≥ 1`, and the wrap is unreachable. So this is a **real defect with a
reachability gate**, not a proven live overflow. Two ways to settle it:

1. find the writer of `*(cred+0x30)+0x220` and confirm the array size / that it is always
   NUL-terminated (if the field is larger than 0x400, or is filled with `memcpy` of an
   attacker-influenced path, this becomes a straight overflow);
2. on hardware, get the sandbox denial log (`FUN_80a1bf30("shm_open", td, path, "/SceWebCore/")`
   at `0xffffffff80a1bf30`) to print the constructed prefix and measure it.

### 1.5 Probe

* `syscall 482` — `shm_open(name_ptr, flags, mode)`.
  * Reachability check: `name = "/SceWebCore/probe"`, `flags = O_CREAT|O_RDWR (0x2)`,
    `mode = 0666`. Positive signal: return `>= 0` (an fd), not `-1/EPERM`.
  * Length check (with `lVar14 == 0`, i.e. no sandbox prefix): pass a 0x400-byte /
    0x500-byte name. Correct code returns `ENAMETOOLONG` (`errno 63`) from `copyinstr`;
    *any success or crash is a positive signal.*
  * If the sandbox-prefix branch is taken, the constructed prefix appears in the
    `FUN_80a1bf30` denial message; that is the measurement of `lVar14`.
* `syscall 483` — `shm_unlink(name_ptr)`: same shape, one argument.
* Supplementary: `sandbox_path` (600) / `randomized_path` (602) are already confirmed
  reachable (`probe1`) — check whether either lets the process influence the credential
  path that feeds `+0x220`.

---

## 2. (Rank 2) evf/osem id table — 3-bit generation gives a deterministic stale-handle alias

**Handlers:** `evf_create` `0x80dd80a0`, `evf_delete` `0x80dd8310`, `evf_open` `0x80dd8920`,
`evf_close` `0x80dd8a80`, `osem_create` `0x80e3e930`, `osem_delete` `0x80e3eb80`,
`osem_open` `0x80e3f030`, `osem_close` `0x80e3f190`.
**Table ops:** `0xffffffff805a2020` (alloc), `805a2520` (set/create), `805a2540`
(set/open), `805a2560` (flag check), `805a2570` (free), `805a25f0` (unlock), `805a2620`
(get-by-handle), `805a29e0` (remove-by-handle).

Per `research/audit_sony_objects.md` §1.1 the handle is
`((entry->gen & 7) << 13) | slot` — **3 bits** of generation — and `805a2620` validates
only `entry->state == 3` and the 16-bit `entry->type`. Verified in the table code itself:

```
0x805a2020 (alloc):  ... 0x805a22d5: mov 0x28(%r14),%eax ; entry->gen
                          0x805a22d9: shl $0xd,%eax
                          0x805a22dc: or  %r13d,%eax     ; | slot
                          0x805a22df: movzwl %ax,%r14d   ; 16-bit handle
0x805a2620 (get):    ... 0x805a2708: mov 0x28(%r13,%rdx,1),%eax ; entry->gen
                          0x805a270d: shl $0xd,%eax
                          0x805a2710: movzwl %ax,%eax    ; <-- gen truncated to 3 bits
                          0x805a2713: or  %ecx,%eax      ; | slot
                          0x805a2715: cmp %r12d,%eax     ; == caller handle ?
```

The slot is reused by `805a2020` from a free bitmap. Therefore:

* create + delete the *same* evf (or osem) slot 8 times;
* the 9th create returns a handle numerically equal to the first one;
* presenting the *first* (stale) handle to `evf_set`/`evf_clear`/`evf_wait`/
  `evf_trywait`/`evf_cancel` (`0xffffffff80dd8740/87c0/8470/8620/8870`) passes
  `805a2620` and operates on the **new** object.

This is deterministic (no race): the generation counter is incremented by the table on
each reuse and is the only thing preventing it, and it is truncated to 3 bits.

**Why it is only Rank 2:** the id table is per-process (`proc+0xc48`), and the type word is
compared in full, so a stale evf handle cannot be turned into a different object family
(`0x110`/`0x120`/`0x2000`, and `namedobj` can only produce `0x1000|subtype`). Within one
process a stale handle aliasing a live same-type object is a self-confusion / logic bug, not
a privilege boundary. It becomes memory-unsafe only if some *other* kernel consumer caches
an evf/osem handle (none found in this batch).

**Probe:** `syscall 538` (`evf_create`) with `(name=0, attr=0, init_bits=0)` and `539`
(`evf_delete`) in a loop of 9, logging the returned handle; then
`syscall 544` (`evf_set`) with the 1st handle and `syscall 543` (`evf_trywait`)
`(handle, bits, mode, &out)` to read back the bit. Positive signal: the 9th create returns
the same 16-bit handle, and the stale handle sets bits on the new object. `evf_wait`
`(handle, bits, waitMode|0x10, &out, NULL)` is the other observable path.

**Probe ABI notes established from the disassembly** (probe11 used the wrong one):
`evf_wait(ef, bits, waitMode, pOutBits, pTimeout)` where `waitMode & 3` must be 1 or 2 and
`pTimeout` is a **32-bit nanosecond-ish value** (`80dd76ac: mov (%r15),%eax`), not a
`timespec`; `osem_create(name, attr, init, max)` requires `0 <= init <= max` and
`max > 0`; `osem_wait(sem, need, pTimeout)` requires `need >= 1`.

---

## 3. (Rank 3) Missing dead-bit test in `evf_clear` / `osem_trywait`

`evf_set`'s core `0xffffffff80dd7b00` starts with

```
ffffffff80dd7b26: testb $0x10,0x49(%r15)    ; obj+0x49 bit 4 == flags bit 0x1000 (dead)
ffffffff80dd7b2b: jne   0xffffffff80dd7c38  ; -> unlock + return
```

and `evf_wait`'s core `0xffffffff80dd7500` does the same at `0x80dd754d`
(`test $0x1000,0x48(%r14)` → return `0xd`). By contrast:

* `evf_clear` (`0x80dd87c0`) goes straight to `mtx_lock(obj+0x20)`,
  `*obj &= bits`, unlock — no dead test;
* `osem_trywait` (`0x80e3ee00`) goes straight to `mtx_lock(obj+0x18)`,
  `count -= need`, unlock — no dead test;
* `osem_cancel` (`0x80e3ef70`) → `0x80e3e530` similarly overwrites `count`.

Standalone this is not memory-unsafe: the object is only freed after the waiter count
(`obj+0x4c`/`obj+0x50`) drains to zero under the object mutex, and a single thread cannot
hold a valid handle to a freed object. It matters only in combination with a concurrent
`delete` (a race, out of scope here) or with the Rank-2 stale-handle alias. Recorded as a
hardening gap, not a finding.

---

## 4. Surfaces found clean (evidence)

### 4.1 `sigreturn` 417 — `0xffffffff80c17bb0`

Frame `sub $0x5c0`, canary at `rbx+0x5a0`; `copyin(uc, rbx+0xa0, 0x500)` ends exactly at
the canary (`0x80c17c04…0x80c17c18`) — no copyin overflow.

Validation before any restore:

```
0x80c17c44: mov 0x170(%rbx),%ecx ; mc_flags
0x80c17c4a: cmp $0x8,%ecx
0x80c17c4d: jae -> EINVAL
0x80c17c5d: mov 0xf8(%r15),%rdx  ; current tf_rflags
0x80c17c64: xor %rax,%rdx        ; ^ user_mc_rflags
0x80c17c67: test $0xffffffffffdab22a,%rdx
0x80c17c6e: je ...
0x80c17ce6: not %edx             ; mc_cs
0x80c17cea: test $0x3,%dl
0x80c17ced: jne -> "sigreturn cs" error
```

so RFLAGS bits that include IOPL (bit 12/13) and VM (bit 17) must match the live trapframe,
and CS[1:0] must be 3. The FPU branch is bounded twice:
`0x80c17d15: mov 0x538(%rbx),%rcx` (`mc_xfpustate_len`), `0x80c17d1c: add $-0x200,%rax`
(global max), `0x80c17d22: cmp %rax,%rcx; jbe` → stack scratch of
`(len+15)&~15`, `len <= global-0x200`; the final `set_fpcontext` `0xffffffff8093dbd0`
re-checks `len >= 0x40` (`0x8093dc2d`) and `len <= global-0x200` (`0x8093dc44`) and rejects
unsupported xstate bits (`0x8093dc4d…0x8093dc5d`). The compact path
(`proc+0xc81 == 0`, `0x80c17dad`) copies a fixed 0x140 from `uc+0x340` and patches only
`scratch[0..0x17]`. No user-controlled size reaches an unbounded copy.

### 4.2 `sigaction` 416 — `0xffffffff80765a10`

* `sig-1` range check `0x80765a8d…0x80765a95` (`cmp $0x7f`), so `sig-1 ∈ 0..0x7f`;
  `ps_sigact[sig-1]` (stride 8, base `+0x0`), `ps_catchmask[sig-1]` (stride 0x10, base
  `+0x400`), and the bitmaps at `+0xc00/+0xc10/+0xc20/+0xc30/+0xc40/+0xc50/+0xc60`
  (`index = (sig-1)>>5 ∈ 0..3`, `0x80765b59`) are all in bounds. The apparent
  “`uVar12 = flags` then used as index” in the Ghidra C is a decompiler variable-coalescing
  artifact; the asm uses `%r13d = sig-1` (`0x80765b28`, `0x80765b46`).
* `sa_flags` is separately bounded `cmp $0x7f` (`0x80765aa2`).
* `sigprop[]` at `0xffffffff817c9b8c` is only read when `sig-1 <= 0x1e`
  (`0x80765d0a: cmp $0x1e,%r13d; jbe`), i.e. sig ≤ 31, and the table has 32 dwords there —
  no OOB.
* input `copyin(act, rbp-0x50, 0x20)` ends at `rbp-0x31`, one byte below the canary at
  `rbp-0x30` (`0x80765a3b` store / check at `0x80765d…`); the 0x20-byte output struct at
  `rbp-0x70` is `bzero`ed at entry (`0x80765a2e: lea -0x70(%rbp),%rdi; mov $0x20,%esi`)
  and `copyout` reads exactly `rbp-0x70..rbp-0x51` (`0x80765ec4: lea -0x70(%rbp),%rdi;
  mov $0x20,%edx`), so no uninitialised stack is leaked.

### 4.3 `thr_get_ucontext` 634 / `thr_suspend_ucontext` 632 / `thr_resume_ucontext` 633

* `thr_get_ucontext` `0xffffffff80641b20`: `sub $0x508`, canary at `rbp-0x30`
  (`0x80641b44` store / `0x80641d14` check). `bzero(rbp-0x530, 0x500)` at
  `0x80641c67…0x80641c76` ends at `rbp-0x31`, i.e. one byte short of the canary. The
  fill `FUN_ffffffff80c1c460(td, rbp-0x4f0, 0)` writes a bounded 0x4c0-byte ucontext at
  `rbp-0x4f0`; copyout is `0x4c0` bytes from `rbp-0x530` (`0x80641ccd…0x80641cd8`), i.e.
  0x40 zero bytes + the filled context, and the tail past the 0x440-byte fill is still
  inside the zeroed 0x500 region — no uninitialised leak, no overflow.
* `thr_set_ucontext` `0xffffffff80641d70` = `return 0x4e` (ENOSYS) — dead.
* `thr_suspend_ucontext` `0xffffffff80641810` and `thr_resume_ucontext`
  `0xffffffff80641a40` both re-lookup with the pid filter:
  `0x80641842: mov 0xbc(%rax),%esi; call 80dbacf0` and
  `0x80641998: mov 0xbc(%rax),%esi; call 80dbacf0` (same in resume at `0x80641a66`).
  No user pointer is dereferenced; state/flags writes are to the looked-up thread.
  No memory-safety defect.

### 4.4 `mmap2` 725 — `0xffffffff80cde080`

Three-instruction thunk into the shared mmap core:

```
ffffffff80cde080: push %rbp
ffffffff80cde081: mov  %rsp,%rbp
ffffffff80cde084: pop  %rbp
ffffffff80cde085: jmp  0xffffffff80cdd9d0
```

`mmap` (477, `0xffffffff80cdd960`) marshals six args into a 0x38 stack struct; `mmap2`
passes the raw args array, so the struct fields map as
`{addr@0, len@8, prot@0x10, flags@0x18, extra@0x20, fd@0x28, offset@0x30}`. The extra field
is the only new input; the core validates it as a small enum
(`0x80cddc5a: cmp $0x4,%rsi; setb`, and `arg4 == 3` is rejected in the MAP_FIXED branch at
`0x80cddc8f…0x80cddc93`) and it is only passed as an alignment/mode argument to the VM
call, never used as a length, index or pointer. The length path has an explicit overflow
guard (`0x80cddcb8…0x80cddcc5`: `(addr&0x3fff) ^ ~0xbfff` compared against `len`) and the
page rounding at `0x80cddd07` is preceded by it. No user-controlled size confusion found.
(NB for probes: on this kernel the mmap2 arg order is
`addr, len, prot, flags, align, fd, offset` — the 5th arg is **not** the fd.)

### 4.5 `rdup` 603 — `0xffffffff8093aff0`

`cap_check(cred, 0x2ab)` is the first thing
(`0x8093b00b: mov $0x2ab,%esi; 0x8093b01b: call 0xffffffff80d052d0`), then:

```
0x8093b041: movslq 0x8(%rbx),%r15      ; fd = (int)args[1]
0x8093b045: test   %r15,%r15
0x8093b048: js     -> EINVAL
0x8093b04e: mov    (%rbx),%edi         ; pid = args[0]
0x8093b059: cmp    0xbc(%rcx),%edi      ; == curproc->pid ?
0x8093b05f: je     -> EINVAL
0x8093b061: call   pfind(pid)
0x8093b06f: mov    0x48(%rax),%rbx      ; fdp = proc->filedesc
0x8093b07c: lock addl $1,0x38(%rbx)     ; filedesc refcount++
0x8093b0a2: call   sx_xlock(fdp+0x40)
0x8093b0a7: mov    (%rbx),%rax          ; fdt
0x8093b0aa: cmp    (%rax),%r15d         ; fd vs fdt->nfiles
0x8093b0ad: jge    -> EINVAL
0x8093b0bb: mov    0x8(%rax,%rcx,1),%r15 ; file* at fdt + fd*0x30 + 8
0x8093b0ce: lock addl $1,0x28(%r15)      ; f_count++
0x8093b0e1: call   0xffffffff80937bc0     ; fde_copy(src fde, &stack, 1)
```

The bound is signed `fd < fdt->nfiles` after a `movslq`+negative test, and the entry stride/layout
matches the install path
(`fde_copy` `0xffffffff80937bc0` copies 0x20 bytes; all four qwords of the destination fde
are written from the initialised stack copy; `fd_alloc` `0xffffffff809378d0` only). No OOB.
The only issue is policy: a process holding capability `0x2ab` can duplicate **any** fd of
**any** other pid — a cross-process read/write primitive, not memory corruption. Worth a
probe (does WebContent hold `0x2ab`?) but out of this batch's memory-safety scope.

### 4.6 evf/osem lifetime and copyout (cross-check, confirmed)

* `evf_delete`/`osem_delete` drain waiters under the object mutex (`0x80dd7e70` /
  `0x80e3e6e0`), unlink the id entry, remove the name under the registry lock
  (`0x80ba2c90`), then decrement `obj+0x50`/`+0x54` and free only at 0.
* the user-visible out values are initialised before any ``copyout`` that can be reached on
  an early path: `local_40 = 0` in `evf_wait`, `local_38 = 0` in `evf_trywait`; the
  timeout/status buffers in `evf_wait`/`evf_cancel`/`osem_wait`/`osem_cancel` are either
  `copyin`'d first or written by the core before `copyout`. No uninitialised-scalar leak.
* `evf_wait`'s timeout is genuinely a 4-byte value: the core reads `mov (%r15),%eax`
  (`0x80dd76ac`) and writes it back in place, so the 4-byte `copyin`/`copyout` is correct,
  not an uninitialised read.
* `evf_open`/`osem_open` `80ba3000` writes the registry **name** to `*out` and returns the
  **object** in rax (`0x80ba30a6…0x80ba30b1`); the id-alloc failure path then frees both
  only when the refcount reaches 0. For a registered object the refcount is always ≥ 1, so
  that `free(name); free(obj);` branch is dead — **no double free**.

---

## 5. Suggested next steps (ordered)

1. Resolve the shm prefix: find the writer of `*(cred+0x30)+0x220` and its array size /
   termination invariant. If it can exceed 0x400, Rank 1 becomes a live kernel heap
   overflow reachable through 482/483 with no capability check (the handlers only consult
   `FUN_80811260` for the *policy* decision, not before the copy).
2. Probe 482/483 on hardware for reachability (fd ≥ 0) before spending exploit work.
3. Probe 538/539/543/544 for the generation wrap (cheap, deterministic) and decide whether
   any in-kernel consumer caches handles; if not, close Rank 2.
4. `rdup` 603: probe `cap_check(0x2ab)`; if WebContent holds it, this is a cross-process fd
   theft/leak primitive that is worth its own report.

---

## 6. Address appendix

| Item | Address / value |
|---|---|
| `shm_open` handler (482) | `0xffffffff80a1c0d0` |
| `shm_unlink` handler (483) | `0xffffffff80a1c560` |
| `strlcpy` helper | `0xffffffff80b663f0` |
| shm create | `0xffffffff80a1bc60` (sets `obj+0x10 = 1`) |
| shm insert | `0xffffffff80a1c040` (`lock addl $1,0x10(obj)`, takes name ownership) |
| shm access / lookup | `0xffffffff80a1bea0` / `0xffffffff80a1c720` |
| shm object refcount | `obj+0x10` |
| shm name registry lock / table | `0xffffffff83cb04e0` / `0xffffffff83cb0508` (mask `0xffffffff83cb0500`) |
| shm permission check | `0xffffffff80755470` |
| id table | `proc+0xc48`; ops `805a2020/2520/2540/2560/2570/25f0/2620/29e0` |
| name registry | `0xffffffff83de5a78`; ops `80ba2af0/3000/2c90/2aa0/2ac0` |
| evf cores | `wait 80dd7500`, `trywait 80dd7a30`, `set 80dd7b00`, `cancel 80dd7d30`, `drain 80dd7e70` |
| osem cores | `init 80e3deb0`, `wait 80e3df10`, `post 80e3e3b0`, `cancel 80e3e530`, `drain 80e3e6e0` |
| `sigreturn` | `0xffffffff80c17bb0`; `set_fpcontext 0xffffffff8093dbd0`; max xsave len global `0xffffffff83dce4f8` |
| `sigaction` | `0xffffffff80765a10`; `sigprop[] 0xffffffff817c9b8c` |
| `thr_get_ucontext` / fill | `0xffffffff80641b20` / `0xffffffff80c1c460` |
| `thr_suspend_ucontext` / `thr_resume_ucontext` | `0xffffffff80641810` / `0xffffffff80641a40` |
| `mmap` / `mmap2` core | `0xffffffff80cdd960` / `0xffffffff80cde080` → `0xffffffff80cdd9d0` |
| `rdup` / `fde_copy` / `fd_alloc` | `0xffffffff8093aff0` / `0xffffffff80937bc0` / `0xffffffff809378d0` |
