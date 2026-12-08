# Static hunt — VFS/namei + IPC, PS5 14.00 (deterministic, WebContent-reachable)

**Status:** subagent note, 2026-12-01. Static only — no hardware, no commits, no publication.
**Target:** `dump/kernel_1400/kernel_1400.elf` (build root `J03984597`), `TEXT_BASE 0xffffffff80210000`,
file offset = `VA − 0xffffffff80210000 + 0x10000`; `dump/sysent_1400.csv`.
**Method:** Ghidra headless (`/tmp/opencode/decomp_flag.py`, project `/tmp/opencode/ghproj`) for
structure, then **every load-bearing claim re-read from `objdump -D -b binary -m i386:x86-64`** on the
text slice (`dd if=dump/kernel_1400/kernel_1400.elf of=text.bin bs=1 skip=$((0x10000))
count=$((0xce0000))`, `--adjust-vma=0xffffffff80210000`; the slice is regenerable and was not kept).
Decompiler traps from the prior notes continue to apply
(`FUN_80461810` = `bcopy(src,dst,n)`, `(n−1)>max` predicates are *caps*, `FUN_80460c20` = `memset(dst,0,n)`,
`FUN_80460e00/eb0` = `copyout/copyin(kva,uva,n)`, `FUN_80461530` = `copyinstr(uva,kva,max,&done)` with
`done` including the NUL).
**Prior work read first:** `research/audit_sony_buffers.md`, `research/subagent_length_surfaces.md`,
`research/subagent_aio_apr_audit.md`, `research/audit_sony_objects.md`, `research/subagent_vm_mmap.md`,
`research/subagent_kqueue_scm.md`, `research/subagent_deterministic_uaf.md`,
`research/subagent_uaf_field_frees.md`, `research/unaudited_surface.md`.

---

## 0. Bottom line

1. **No clean deterministic kernel write (and no deterministic free of a live object) was found in the
   requested VFS/namei + IPC set.** Every user-length copy in the reachable handlers is either
   fixed-size with an exact-match check, or capped by a correct 32/64-bit bound, or writes only to
   user VAs through the range-checked `copyout`.
2. **The one real missing bound in scope is a latent heap overflow in the POSIX `shm`/`ksem` name
   prefix construction.** It is a genuine `0x400 − strlen(prefix)` underflow with no check, and the
   buffer is a 0x400 `M_TEMP` allocation. It is **not reachable today** because the prefix is the
   process's sandbox mount root, which is one of the fixed strings classified in `FUN_808118f0`
   (longest ≈ 48 bytes, `/mnt/sandbox/pfsmnt/<9>-app0-patch0-union/`). See §3 for the exact site and
   the reachability argument.
3. **The SysV IPC family is dead in 14.00.** `semsys`/`msgsys`/`shmsys`, the `semget`/`semop`/
   `semctl`/`msg*`/`shm*` numbers 220–231, and the POSIX `kmq_*` 457–462 all share handler
   `0xffffffff80b0b180`, a 9-byte thunk to `0xffffffff8076aa20`, which sends SIGSYS (12) to the caller
   and returns `ENOSYS` (0x4e). There is no SysV IPC parser to audit.
4. The most complex Sony-specific arithmetic in scope — the `getdents`/`getdirentries` 0x10000
   fallback (`0x80b0a4f0`) — was re-derived instruction-by-instruction and is **bounded**: the
   kernel buffer is 0x10000, `nbytes ∈ [0x200,0xffff]`, `kept ≤ nbytes`, and the final `copyout`
   length is exactly `nbytes`. Details and the one decompiler trap in §6.3.
5. `randomized_path` (602) is safe: the only writer of `proc+0x5c8` is its own `copyinstr(...,0x100)`,
   so the old length is ≤ 0x100 and the 0x100 stack buffer at `proc+0xa38`-length is never overrun.
   The user-supplied `u64` read from `args[2]` is clamped by `uVar6 < oldlen` before it becomes a
   `copyout` length (§6.1). The Sony path-strip helpers (`0x805955f0`, `0x80d48850`) use the same
   `proc+0xa38/proc+0x5c8` pair and are also bounded by construction.

Ranked list and the exact primitive shape are in §9.

---

## 1. Reachability baseline (read before ranking)

* WebContent is `uid 1`, `is_in_sandbox = 1`, with a live app ctx (`proc+0x578 != 0`; probe134).
* `open`/`openat`/`stat`/`fstat`/`fstatat`/`getdents`/`getdirentries`/`readlink`/`__getcwd`/`pipe2`/
  `socketpair`/`thr_*`/`sig*`/`kqueue`/`kevent` are standard FreeBSD 11 numbers and are assumed
  passable through the WebContent filter (many were already probed in the repo).
* Sony-specific numbers in scope with a libkernel_web stub: `randomized_path` 602, `sandbox_path`
  600, `mname` 588, `get_authinfo` 587, `get_self_auth_info` 607, `is_in_sandbox` 585,
  `physhm_open/unlink` 629/630, `shm_open/unlink` 482/483, `ksem_*` 400–408/441, `dynlib_*`
  589–599, `openintr` 716, `set_uevt` 640. `randomized_path` and `is_in_sandbox` are *confirmed*
  reachable (`research/unaudited_surface.md`).
* Cred gates seen in this pass:
  * `80810f20` = `(cred[0x60] >> 62) & 1` (privileged) — gates `sandbox_path`, `set_timezone_info`,
    `apr_ctrl`, stats, `budget_*`.
  * authid allow-list `80810fb0/fd0/110a0` (`0x4800000000010003/6/7`) — gates `dl_get_*`,
    `acinfo_*`/`fgcinfo_*`; WebContent is a `0x48000000100000xx` WebCore id, so not reachable.
  * `cap_check(0x2ab)` — gates `rdup`, `modify_ldt`-style paths, most `*at` syscalls' *wrapper*
    (interesting: `open`, `openat`, `access`, `unlink`, `linkat`, `mkdirat`, `renameat`,
    `futimens`, `utimensat`, `statfs`, `getfsstat`, `readlink`, `pathconf`, `fpathconf` all call
    `80d052d0(td,0x2ab)` first). This is a *policy* cap that WebContent must already pass (it can
    open files), so it is treated as non-blocking for those handlers; it is called out where it
    matters.
  * `cap_check(0x2ad)` — `dmem_container`, `set_vm_container`.

---

## 2. What was checked (summary)

| Family | Handlers | Verdict |
|---|---|---|
| `open`/`openat`/`openintr` | `80b05710`/`80b05760`→`80b057b0`, `80b05d00` | **safe** (§6.2) |
| `namei` | `80802730` (init), `80800c60` (lookup) | **safe** (§6.2) |
| `stat`/`lstat`/`fstat`/`fstatat` | `80b07730`/`80b07b70`/`809384a0`/`80b07ac0`→`80b077c0` | **safe** (§6.4) |
| `statfs`/`fstatfs`/`getfsstat` | `80b047c0`/`80b04a30`/`80b04df0` | **safe** (§6.5) |
| `pathconf`/`fpathconf` | `80b07c20`/`80938730` | **safe** |
| `getdents`/`getdirentries` | `80b0acf0`→`80b0a4f0`; `80b0a4f0`→`80b0a7d0` | **safe** (§6.3) |
| `readlink` | `80b07d20` | **safe** (§6.6) |
| `__getcwd` | `809a04a0`→`809a0650`/`809a10d0` | **safe** (§6.7) |
| `unlink`/`rename`/`mkdir`/`symlink` and `*at` | `80b06e60`/`80b09d60`/`80b0a1f0`/`80b06b00`, `80b069a0`, `80b06e20`, `80b0a1b0`, `80b07110`, `80b0a490` | **safe** (path pointers + explicit pathseg 0) |
| `futimens`/`utimensat`/`futimes`/`utimes` | `80b09420`/`80b09740`/`80b091f0`/`80b08c20`; parser `80b095e0` | **safe** (§6.8) |
| `pipe`/`pipe2`/`socketpair` | `80a11740`/`80a117a0`; `8073a080` (kqueue note) | **safe** |
| `shm_open`/`shm_unlink` | `80a1c0d0`/`80a1c560`, prefix build `80b663f0` | **candidate 1** (§3) |
| `ksem_open/unlink/close/destroy/wait` | `80e6c4a0`/`80e6c8b0`/`80e6c8e0`/`80e6cc20`/`80e6d350`/`80e6ceb0` | **candidate 2** (fd leak) / otherwise safe (§4) |
| `physhm_open/unlink` | `80b2b130`/`80b2b760` | safe w.r.t. memory; `..` policy bug only |
| `shm` page path / `mmap` of shm / `shm_truncate` | `80a1b1f0`, `80a1ada0` | prior NEG (`subagent_vm_mmap.md` §H1) |
| `jitshm_create/alias` | `80910a70`/`80910e50` | cred-gated, measured EPERM (`audit_sony_objects.md`) |
| `set_uevt` | `80cb31c0` | dead stub (`xor eax,eax; ret`) |
| `mname` | `80ce1b40`→`804dae50`→`804d2350`/`804d0680` | **candidate 3**, no corruption found (§5) |
| `kqueue`/`kevent` | `8051b230`/`8051b830` | prior NEG (`subagent_kqueue_scm.md` §6) |
| `evf_*`/`osem_*` | `80dd80a0`…/`80e3e930`… | prior NEG |
| `sig*` | `80765a10` (action), `80767d60` (altstack), `80768580` (queue), `80766ed0` (timedwait), `80c17bb0` (return) | safe / standard (§6.9) |
| `thr_*` | `80640700`/`806407f0`/`80640e00`/`80640f70`/`80641100`/`80641550`/`80641670` | **safe** (§6.10) |
| SysV IPC (`sem/msg/shm`, `kmq`) | `80b0b180`→`8076aa20` | **dead: SIGSYS + ENOSYS** (§7) |
| `dl_get_*`/`dynlib_get_*` | `806fef50`/`806ff3d0`/`80553cf0`/`80553f90` | authid-gated or fully bounded (§6.11) |
| `get_authinfo`/`get_self_auth_info` | `806ea4e0`/`80ce1c60` | zeroed output, safe (§6.12) |
| `set_timezone_info` | `808c96d0` | bit-62 gated; `n*16`, n∈[1,0x200] into a 0x2000 global |
| `set_vm_container`/`dmem_container` | `80ce1a60`/`805d6a20` | `cap_check(0x2ad)`; index ∈ {0,1} |
| `__sysctl` | `80760b70` | namelen ∈ [2,24], 0x60 stack array, safe |
| `ioctl` | `806f59a0` | size ≤ 0x1fff, `≤0x80` stack / else malloc, exact free; safe |
| `setgroups` | `804b1880` | cap-gated; `n ≤ ngroups_max+1`, stack only if `n<0x11` |
| `ftruncate` | `806f5980`→`806f5830` | negative rejected; standard |
| `getdents` fallback alloc | `80e314c0(0x10000, 0x102)` | M_ZERO, no leak |

---

## 3. Candidate 1 — `shm`/`ksem` name prefix: `0x400 − strlen(prefix)` with no underflow check

**Syscalls / handlers**

| # | name | handler | uses the pattern |
|---|---|---|---|
| 482 | `shm_open` | `0xffffffff80a1c0d0` | yes (`0x80a1c191..c284`) |
| 483 | `shm_unlink` | `0xffffffff80a1c560` (→`80a1c720`) | yes (`0x80a1c593..`) |
| 405 | `ksem_open` | `0xffffffff80e6c8b0`→`80e6c4a0` | yes (`0x80e6c913..c978`) |
| 406 | `ksem_unlink` | `0xffffffff80e6c8e0` | yes (`0x80e6c913`-style) |
| 629 | `physhm_open` | `0xffffffff80b2b130` | **no** prefix (raw path + `/SceWebCore/` check) |
| 630 | `physhm_unlink` | `0xffffffff80b2b760` | **no** prefix |

### 3.1 The code

`FUN_80b663f0` is a `strlcpy`-style helper with a non-obvious return value: it copies at most
`param_3−1` bytes and NUL-terminates, but it then **keeps scanning the source to its NUL** and returns
the *full* source length:

```c
char * FUN_ffffffff80b663f0(long dst, char *src, long max) {
  ...
  if (max == 0) { scan to NUL }                 // returns strlen(src)
  else {
    for (l = 0; ; l++) {
      if (max-1 == l) { dst[l]=0; pc=src+l; goto scan; }
      c = src[l]; dst[l]=c; if (c==0) break;
    }
  }
  return pc + ~(ulong)src;                      // == strlen(src)
}
```

`shm_open` (same shape in `shm_unlink`, `ksem_open`, `ksem_unlink`):

```
80a1c191  mov  0x140(%rbx),%rax        ; rax = td->td_ucred
80a1c198  mov  $0x220,%r13d
80a1c1a5  add  0x30(%rax),%r13         ; r13 = *(u64*)(cred+0x30) + 0x220  <- sandbox root string
80a1c1a9  mov  %r13,%rdi
80a1c1ac  call 804736f0                ; strcmp(prefix, "/")
80a1c1b3  je   0x80a1c24f              ; prefix=="/" -> len=0
80a1c1b9  mov  $0x400,%edx
80a1c1be  mov  %r15,%rdi               ; r15 = malloc(0x400) name buffer
80a1c1c1  mov  %r13,%rsi               ; prefix
80a1c1c4  call 80b663f0                ; rax = strlen(prefix)  (NOT the copied count)
...
80a1c251  mov  %r15,-0x48(%rbp)        ; save buffer
80a1c255  lea  (%r15,%rax,1),%r13      ; dst = buffer + strlen(prefix)   <-- past the chunk if >0x400
80a1c259  mov  $0x400,%r15d
80a1c271  sub  %rax,%r15               ; r15 = 0x400 - strlen(prefix)    <-- unsigned underflow
80a1c279  mov  %r12,%rdi               ; user name pointer (args[0])
80a1c27c  mov  %r13,%rsi               ; dst
80a1c27f  mov  %r15,%rdx               ; maxlen = 0x400 - len (64-bit)
80a1c282  xor  %ecx,%ecx
80a1c284  call 80461530                ; copyinstr(user, buf+len, 0x400-len, 0)
```

`ksem_open` is the same arithmetic with different registers:

```
80e6c913  mov  0x140(%r14),%rax
80e6c91a  mov  $0x220,%r13d
80e6c927  add  0x30(%rax),%r13         ; prefix
80e6c92e  call 804736f0                ; strcmp(prefix,"/")
80e6c937  mov  $0x400,%edx
80e6c942  call 80b663f0                ; rax = strlen(prefix)
...
80e6c961  lea  (%rbx,%rax,1),%r13      ; dst = buf + len
80e6c965  sub  %rax,%r15               ; 0x400 - len
80e6c973  mov  %r15,%rdx
80e6c978  call 80461530                ; copyinstr(user, buf+len, 0x400-len, 0)
```

### 3.2 Why it is deterministic (if the prefix can ever be long)

* The destination is the 0x400 `M_TEMP` buffer allocated immediately above; the copy length is a
  **64-bit** `0x400 - strlen(prefix)`, i.e. `0xFFFF_FFFF_FFFF_xxxx` for `strlen(prefix) > 0x400`.
* `copyinstr` then copies the caller's name (a NUL-terminated user string) into `buf + strlen(prefix)`,
  i.e. starting *past* the end of the allocation. The overflow length is
  `strlen(prefix) + strlen(name) + 1 − 0x400` bytes; the content is fully attacker-controlled and the
  source is user memory.
* It is single-threaded, no race, no heap grooming needed — the only precondition is a long prefix.
* A crash (unmapped page after the heap) is also deterministic if the name is long enough.

### 3.3 Reachability: why it is *not* a live primitive today

The prefix object is `*(ucred+0x30)`; `FUN_80e12eb0` confirms it is a Sony per-credential context with
a `+0x100` type word, a `+0xb0` pointer (its `+0x18` is compared to a vnode), and the string at
`+0x220`. `FUN_808118f0` classifies exactly those strings:

```c
/* FUN_808118f0: 1..0xc or 9 for "/" */
"/system/", "/system_ex/", "/update/", "/preinst/", "/preinst2/",
"/mnt/sandbox/pfsmnt/<9 chars>-app0-patch0-union/", "/usb/", "/mnt/mdiag/",
"/mnt/usbXX/", "/host/", "/hostapp/", "/mnt/workspace/", "/mnt/diag/",
"/mnt/rdiag/", "/mnt/update/", "/"
```

The longest (`/mnt/sandbox/pfsmnt/` + 9 + `-app0-patch0-union/`) is about 48 bytes. FreeBSD also
bounds path strings by `MAXPATHLEN = 0x400` *including* the NUL, so even a generic mount path can be at
most 0x3ff bytes, leaving `0x400 − len ≥ 1` (copyinstr with maxlen 1 writes only the NUL). No
user-reachable writer of `cred+0x30+0x220` was found:

* `randomized_path` (602) writes `proc+0xa38` and `proc+0x5c8`, **not** this object.
* `sandbox_path` (600) writes `proc+0x3d8` (bit-62 gated).
* `setgroups`/`setlogin`/`chdir`/`mount` do not touch it.

**Primitive shape if the prefix were attacker-influenced:**
controlled linear heap overflow out of a 0x400 `M_TEMP` chunk (name bytes, unbounded length), which is
a strong heap-overflow/adjacent-chunk primitive. Today it is a latent robustness bug, not a
WebContent primitive. This is the closest thing to a controlled write found in scope.

---

## 4. Candidate 2 — `ksem_close`/`ksem_destroy`: deterministic fd-tables leak on a duplicated semaphore

**Syscalls:** 400 `ksem_close` (`0x80e6cc20`), 408 `ksem_destroy` (`0x80e6d350`),
405 `ksem_open` (`0x80e6c8b0`), 404 `ksem_init` (`0x80e6c480`).
**Object:** `sem = malloc(0x80, M_TEMP, M_WAITOK|M_ZERO)` at `0x80e6d4b0`; refcount at `+0x00`,
value `+0x10`, waiters `+0x28`, flags `+0x2c` (`bit0` = unnamed/init, `bit1` = destroyed);
fo_close = `0x80e6d750` (`*file = 0; atomic_dec(sem->ref); free at 0`).

`ksem_close` (named only) and `ksem_destroy` (unnamed only) both *should* call `closefd`
(`0x80938260`) to drop the fd-table reference. The `ksem_close` destroyed branch skips it:

```
80e6cc70  cmpw  $0x9,0x20(%r15)        ; f_type == DTYPE_SEM
80e6cc76  jne   ...
80e6cc7b  testb $0x2,0x2c(%rax)        ; sem->flags & DESTROYED
80e6cc7f  jne   0x80e6ccc8            ; -> destroyed branch
80e6cc84  testb $0x1,0x2c(%rax)        ; unnamed? -> EINVAL
80e6cc88  jne   0x80e6cd00
80e6cc8d  call  80938260               ; NORMAL named path: closefd(td, fd)
80e6cc95  lock xadd $-1,0x28(%r15)     ; fput (drops the fget ref)
...
80e6ccc8  lock xadd $-1,0x28(%r15)     ; DESTROYED branch: fput only, no closefd
80e6ccd6  jne   ...
80e6ccd8  call  80937700               ; fdrop if the fget ref was the last one
```

**Deterministic sequence (single thread):**

1. `fd = ksem_open("/name", O_CREAT, 0600, 1)` — named sem, refcount 2 (name node + file).
2. `fd2 = dup(fd)` — same `struct file`, `f_count = 2`.
3. `ksem_close(fd2)` — named path: `closefd(fd2)` + `fput`; `f_count` back to 1 (fd still installed).
   (Or `ksem_unlink("/name")` first to drop the name ref — see below.)
4. `sem_unlink`/`close` combinations do not free while the fdt reference exists.

The interesting variant is on the **unnamed** side, where `ksem_destroy` is the legal close:

1. `fd = ksem_init(1)` — unnamed, flags = 1, refcount 1 (file).
2. `fd2 = dup(fd)`.
3. `ksem_destroy(fd)` — sets `flags |= 2`, then `closefd(fd)`: `f_count 2→1` (fd2 keeps the file),
   `fo_close` is not called, so `sem` is not freed.
4. `ksem_close(fd2)` — `f_type==9`, `flags & 2` set → destroyed branch: `fput` only, **fd2 is never
   removed from the fd table** and the error is `EINVAL`.
5. `fd2` remains installed forever (and the sem/fd object with it). `close(fd2)` would eventually call
   `fo_close` and free the sem, so this is a *leak*, not a UAF/double-free.

**Why it is deterministic:** pure single-threaded control flow; `dup` is not even required for the
semaphore itself (it is required only to keep the file alive past `destroy`).
**Why it is not a strong primitive:** the fdt reference keeps `f_count > 0`, so `fdrop` never frees the
file while fn is installed; the sem is kept alive by the file reference. No controlled write and no
free of a live object. Use: fd/ksem resource exhaustion in a long-lived WebContent process.

---

## 5. Candidate 3 — `mname` (588): unprivileged `vm_map` naming, entry coalescing, no corruption

**Syscall:** 588 / `0x24c`, handler `0xffffffff80ce1b40`; no cred/cap gate.
**ABI:** `mname(addr, len, name)` — the handler copies the name with `copyinstr(...,0x20)`, validates
`addr/len` against the process `vmspace` (`vmspace+0x20` min, `+0x28` max), rounds to 16 KiB pages,
then calls `vm_map_set_name`.

```c
/* 0x80ce1b40 */
lVar2 = proc->vmspace;                                  /* proc+0x200 */
if (lVar2->min <= addr) {
  len = args[1];
  if (len <= lVar2->max - addr && addr < lVar2->max) {
    copyinstr(args[2], local_58 /*0x20*/, 0x20, 0);
    base = addr & ~0x3fff;
    end  = roundup(len + (addr & 0x3fff), 0x4000) + base;
    if ((addr>>40) < 0xf && 0x80000000000 < end)
      FUN_80a2e060(proc, base, roundup(...), name);     /* a53mm naming */
    FUN_804dae50(vmspace, base, end, name);              /* vm_map_set_name */
  }
}
```

`0x804dae50` takes the map lock, calls `0x804d2350`, then unlocks. `0x804d2350` walks the entries in
the range, splits/clips at the ends, does `strlcpy(entry+0x150, name, 0x20)` (bounded, entry name
slot) and calls `0x804d0680` (entry coalesce).

The coalesce function **is guarded against submaps**:

```
804d06a5  mov  0xc(%r10),%eax          ; entry->eflags
804d06ae  test $0x43102,%eax           ; includes MAP_ENTRY_IS_SUB_MAP (0x2)
804d06b3  jne   <skip coalesce>
```

so the `vm_object_deallocate` (`0x8066a520`) and `vm_map_entry_free` (`0x804ceef0`) in the merge path
are only reached for ordinary entries. The name copies are `strlcpy`/`bcopy` into fixed 0x20 slots
(`0x80b663f0`, `0x804daae0` allocates a 0x?? "link" node and copies the name with the same bounded
helper). `mname` also allocates a name-range node per call (zone `82f98c08`) so a loop leaks those
nodes, but that is a leak, not corruption.

**Verdict:** `mname` is a genuinely un-gated, user-visible VM-map naming primitive (useful for shaping
`/proc`-style reporting or mapping accounting) but I found **no OOB, no type confusion, no free of a
live object**. It is listed as the third "closest to a primitive" because it is reachable without any
gate and it mutates vm_map entries; the coalesce guard is the reason it is not a bug.

---

## 6. Audited negatives, with the evidence that matters

### 6.1 `randomized_path` (602) — `0x80c471b0`

```
80c471d9  cmpq $0x0,(%rsi)             ; args[0] (newpath) == NULL ?
80c471e7  call 80d052d0(0x2af)         ; cap 0x2af
80c47219..2f  copyinstr(args[0], -0x130, 0x100, &len)
80c4725f  call 80990250(args[2])       ; fuword64(args[2]) -> uVar6 (user length, 64-bit)
80c4727b  mtx_lock(proc+0x148)
80c47284  movslq 0x5c8(%rdi),%r14      ; oldlen
80c472af  mov %r13d,0x5c8(%rdi)        ; store newlen (<=0x100)
             bcopy(proc+0xa38, stack0x100, oldlen)
             bcopy(newpath_0x100, proc+0xa38, newlen)
80c472..  if (uVar6>0 && oldlen>0) {
            if (uVar6 < oldlen) { copyout(0x100buf, out, uVar6-1); subyte(out+uVar6-1,0); }
            else                { copyout(0x100buf, out, oldlen); }
          }
          suword64(args[2], oldlen)
```

* `proc+0x5c8` is written only here (`0x80c472af`), max `0x100` (copyinstr max 0x100, `done` includes
  NUL). The `0x100` stack buffer therefore always fits the old path.
* The user `u64` from `args[2]` only selects the copyout length, and the `uVar6 < oldlen` test caps it
  at `oldlen−1 ≤ 0xff`. The else branch is exactly `oldlen ≤ 0x100`.
* The `bcopy` argument order is source-first (`FUN_80461810`), so the copies are
  `old path -> stack`, `new path -> proc+0xa38`. No inverted copy.
* `FUN_80990250` is `fuword64(user_ptr,&val)` (SMAP-safe) — failure yields `-1`, which is negative
  and skips the copyout.

### 6.2 `open`/`openat`/`namei`

* `open` (`80b05710`) and `openat` (`80b05760`) both call `80b057b0(td, dirfd, user_path, pathseg=0,
  flags, mode, intr)`; `openat` reads `pathseg` as the constant 0, never from user. `openintr`
  (`80b05d00`) is the same with `intr=1`.
* `namei` init `80802730` stores `path` and flags; lookup `80800c60` does
  `copyinstr(user, 0x400 UMA buf, 0x400, &done)` (max path 0x3ff+NUL). The symlink expansion path
  uses `local_88 = 0x400` for `VOP_READLINK`, checks `if (0x3ff < namelen + (0x400 - resid))` →
  `ENAMETOOLONG` (`0x80801xx`), and `bcopy`s only within `[0,0x3ff]`. This is upstream 11.4 code with
  the 16 KiB page size; no Sony length change.

### 6.3 `getdents` / `getdirentries` (`0x80b0a4f0`, core `0x80b0a7d0`)

The only tricky part is the fallback entered when the direct `VOP_READDIR` into the user buffer fails:

```
80b0a532  test %eax,%eax ; je 0x80b0a60b        ; success -> no fallback
80b0a541  cmpb $0,0xc81(%proc) ; jne out        ; Sony mode flag
80b0a551  cmp  $0xffff,nbytes  ; ja out
80b0a562  cmp  $0x200,nbytes   ; jb out         ; fallback only for 0x200..0xffff
80b0a57e  call malloc(0x10000, M_WAITOK|M_ZERO)
80b0a5a2  call 80b0a7d0(..., kernel_buf, 0x10000, ..., flags=1 /*UIO_SYSSPACE*/)
80b0a5c2  rax = resid - 0x10000; jne 0x80b0a665  ; bytes_read = -rax
80b0a665  rcx = -rax; if (rcx <= 7) EIO
80b0a671  r9w = *(u16*)(buf+4)                  ; first d_reclen
80b0a676  if (bytes_read < r9) EIO
80b0a692..6e8: walk records; rdx = kept; each step checks d_reclen>=8 and
              rdx + next_reclen <= nbytes; on malformed/short: truncate
80b0a76e  rsi = nbytes - kept; patch *(u16*)(first+4) = first_reclen + rsi;
          memset(first + kept, nbytes - kept);   /* first+kept == buf+kept */
80b0a783  lseek(fd, base + kept, SEEK_SET)
80b0a5d6  copyout(kernel_buf, user_buf, rdx)     ; rdx = kept + (nbytes-kept) = nbytes
```

* `kept ≤ nbytes` is maintained: the first record is made to fit (`0x80b0a6bc..6e3`); each subsequent
  record is only adopted if `rdx + reclen ≤ nbytes` (`0x80b0a74e`). Therefore
  `buf+kept+(nbytes−kept) = buf+nbytes`, and `nbytes ≤ 0xffff < 0x10000`, so the `memset` and the
  `copyout` stay inside the 0x10000 kernel buffer. The buffer is `M_ZERO` (flags `0x102`), so the
  un-overwritten tail is zero, and the `memset` zeroes the remainder anyway.
* `sys110_getdents` (`80b0acf0`) builds a `{fd, buf, nbytes, basep=NULL}` arg block and calls the same
  core, so 32-bit `getdents` cannot reach a different parser.

### 6.4 `stat`/`fstat`/`fstatat`

* `fstat` (`809384a0`) gets the file under `fget`, calls the file-type `fo_stat` into
  `local_c0[0x78]`, then `copyout(local_c0, user, 0x78)`. The ksem and shm `fo_stat`s both start with
  `memset(stat,0x78)` (`0x80e6d6a0`, `0x80a1adf0`); `vn_stat` (`0x808bbb40`) also `memset`s.
* `stat`/`fstatat` share `kern_statat` `0x80b077c0`: it `copyin`s the user's `u64 size` and requires
  `size == 0x160` (dynlib) or uses `vn_stat` for file stats; the stat object is copied into the
  caller's kernel buffer with 15 qwords (0x78) and then `copyout 0x78`.
* No user length reaches either copy.

### 6.5 `statfs`/`fstatfs`/`getfsstat`

* `statfs` (`80b047c0`) / `fstatfs` (`80b04a30`) sanitize the mount `statfs` into a 0x1d8 stack buffer
  and `copyout 0x1d8`; every producer `memset`s/`bcopy`s exactly 0x1d8.
* `getfsstat` (`80b04df0`): `count = bufsize / 0x1d8` (64-bit `bufsize`, negative rejected); each
  output element is `copyout(rec, cursor, 0x1d8)` and the cursor stops when `count` elements were
  emitted. `min(found,count)` is returned. Safe.

### 6.6 `readlink` (`80b07d20`)

`size = args[2]` (64-bit) is only rejected if `size > FUN_806f4a10()` (`INT_MAX` or `LONG_MAX`);
then the uio `{base=userbuf, len=size, resid=size, segflg=UIO_USERSPACE}` goes to `VOP_READLINK`.
The filesystem copies at most the symlink length (≤ `MAXPATHLEN`); the syscall returns
`size − resid`. No kernel buffer is indexed by `size`; a too-small user buffer is the caller's own
address space.

### 6.7 `__getcwd` (`0x809a04a0` → `0x809a0650` / `0x809a10d0`)

`size = args[1]` (u32), requires `size > 1`, `alloc = min(size, 0x400)`. The path builder starts with
`buf[alloc−1]=0`, then repeatedly `if (offset == 0) return ENOMEM; buf[--offset]='/'` and
`FUN_809a10d0` copies a cached component only after checking `offset >= namelen`, writing at
`buf + (offset − namelen)`. Success is `*out = buf + offset` and `strlen` of it is
`alloc−1−offset`; `copyout(out, user, strlen+1) ≤ alloc ≤ user size`. Safe.

### 6.8 `futimens`/`utimensat`/`futimes`

`80b095e0` `copyin`s exactly `0x20` (two `timespec`s) into the caller's 0x20 buffer, handles
`UTIME_NOW`/`UTIME_OMIT` sentinels, and range-checks `tv_nsec < 1000000000`; the uio/vnode setattr
in `80b08e40` uses a fixed `vattr` (`0xa8`). No user length.

### 6.9 Signals

* `sigaction` (`80765a10`): `copyin 0x20` into `local_58` (0x20, ends at the canary), sig ∈ 1..0x80,
  copyout 0x20 from a 0x20 zeroed buffer.
* `sigaltstack` (`80767d60`): `copyin 0x18`, `copyout 0x18`, both local records are exactly 0x18.
* `sigqueue` (`80768580`): sig ∈ 1..0x80, zeroes the 0x70 `siginfo`, no user length.
* `sigtimedwait` (`80766ed0`): `copyin 0x10` sigset and 0x10 timeout, `copyout 0x50` `siginfo`;
  `kern_sigtimedwait` initialises the `ksiginfo` (`ksiginfo_init`).
* `sigreturn` (`80c17bb0`): `copyin 0x500` into `[rbp-0x560,rbp-0x60)` (exactly to the canary),
  validates `uc_flags < 8`, `eflags & mask ==`, `cs & 3 == 3`; xfp length is bounded by
  `DAT_83dce4f8 − 0x200` before the `alloca`. Standard FreeBSD `set_fpcontext` path.

### 6.10 Threads

* `thr_create` (`80640700`): fixed `copyin 0x500` into a `0x520` frame.
* `thr_new` (`806407f0`): `size` must be `≤ 0x68` (unsigned `ja` after `cmp $0x68`); `memset 0x68`
  covers the whole `thr_param`; `copyin(size ≤ 0x68)`.
* `thr_set_name`/`thr_get_name` (`80641550`/`80641670`): `copyinstr(...,0x20)`, `strlcpy(...,0x20)`,
  `copyout(strnlen+1 ≤ 0x20)`.
* `thr_kill`/`thr_kill2`/`thr_suspend`/`thr_wake`: sig `< 0x81`, fixed 0x70 `siginfo`, same-process
  pid filter.

### 6.11 Loader metadata

* `dl_get_list` (`806fef50`) / `dl_get_info` (`806ff3d0`) are authid-gated (`80810fb0/fd0/110a0`) and
  fully bounded; `dynlib_get_info` (`80553f90`) requires the user's size word to be `0x160`, allocates
  0x160, `80554130` starts with `memset(buf,0x160)` and `copyout 0x160`.
* `dynlib_get_list` (`80553cf0`→`80553d20`): `count` is the user's element count; it refuses when
  `obj_count > count`, allocates `obj_count*4`, walks the list under the loader lock, and
  `copyout(copied*4)`.

### 6.12 `get_authinfo`/`get_self_auth_info`

* `get_authinfo` (`806ea4e0`) `bzero`s (`806a3ac0`) the 0x88 output, fills it from `cred+0x58` or with
  `authid`/flags, and `copyout 0x88`.
* `get_self_auth_info` (`80ce1c60`) `copyinstr`s the path (0x400 UMA), opens it, calls
  `80811b90(cred+0x58, out)` which initialises all 17 qwords of the 0x88 record (explicit zero stores
  for `[0..4]`, `[5..8]`, `[9..0x10]`), and `copyout 0x88`.

---

## 7. Dead surfaces (confirmed)

* **SysV IPC** — syscall rows 169/170/171, 220–231 and 457–462 all dispatch to `0x80b0b180`:
  ```
  80b0b180  e9 9b f8 c5 ff  jmp 0xffffffff8076aa20
  8076aa20  ... bzero(siginfo,0x70); si_signo=0xc; si_code=0x10006;
               80768e90(proc, td, 0xc, siginfo); return 0x4e
  ```
  That is SIGSYS + `ENOSYS`; no `semget`/`semop`/`msgsnd`/`msgrcv`/`shmget`/`shmat`/`kmq_*` parser
  exists in 14.00. Any prior "SysV IPC" lead is dead.
* **`set_uevt` 640** — `0x80cb31c0` is 9 bytes: `push rbp; mov rbp,rsp; xor eax,eax; pop rbp; ret`
  (returns 0, touches no argument). (Re-confirmed.)
* **`jitshm_create/alias` 533/534** — credential bits `cred+0x68` 62/61; measured EPERM
  (`audit_sony_objects.md` §4.2).
* **`test_debug_rwmem` 619** — `0x80c48080` is `return 0x4e` (ENOSYS), dead.
* **`acinfo_get_all_for_coredump`/`fgcinfo_get_all_for_coredump` 720/731** — authid-gated
  (`808110a0`/`80810fd0`), fixed 0xd0 records from loader-owned tables, no user count.

---

## 8. Explicit negatives (one line each)

| Claim | Verdict |
|---|---|
| `randomized_path` overflows its 0x100 stack buffer with the old `proc+0xa38` path | **false** — only writer caps newlen at 0x100 |
| `randomized_path` has a user-controlled `copyout` length | **partly true** (`fuword64(args[2])`) but clamped `uVar6 < oldlen ≤ 0x100` |
| `getdents`/`getdirentries` 0x10000 fallback overflows the kernel buffer | **false** — `kept ≤ nbytes ≤ 0xffff`, memset/copyout stay in 0x10000 |
| `getdents` leaks uninitialised kernel heap in the truncated tail | **false** — buffer is `M_ZERO` and the tail is `memset` |
| `__getcwd` `copyout` exceeds the user `size` | **false** — the path is NUL-terminated at `buf[size−1]` |
| `readlink` uses a user length as a kernel copy length | **false** — uio_resid only; filesystem supplies the length |
| `fstat`/`fstatat` `copyout 0x78` leaks uninitialised stack | **false** — `vn_stat`/`fo_stat` `memset(0x78)` |
| `ksem_*` has a use-after-free / double-free | **false** — per-file ref drops in `fo_close` (`0x80e6d750`) and `ksem_unlink` (`0x80e6ca20`); destroy only closes at waiters==0 |
| `ksem_close` leaves a destroyed semaphore fd installed | **true**, but leak only (§4) |
| `physhm_open` `copyinstr` has a length bug | **false** — fixed 0x400 buffer, fixed 0x400 max |
| `mname` lets a user name a submap and free a `vm_map` as a `vm_object` | **false** — coalesce guard `eflags & 0x43102` excludes submaps |
| any SysV `sem`/`msg`/`shm` syscall is implemented | **false** — SIGSYS + ENOSYS (§7) |
| `thr_new` copies a user length into a smaller stack buffer | **false** — size ≤ 0x68, buffer 0x68 |
| `sigreturn` frame copy exceeds the stack buffer | **false** — 0x500 into `[rbp-0x560,rbp-0x60)` |

---

## 9. Ranked list (by remaining proximity to a deterministic write/free)

| rank | finding | class | deterministic? | WebContent reachable? | confidence |
|--:|---|---|---|---|---|
| 1 | `shm`/`ksem` name-prefix `0x400−strlen(prefix)` underflow (`0x80a1c271`, `0x80e6c965`; helper `0x80b663f0`) | controlled linear heap overflow out of a 0x400 `M_TEMP` chunk **if** prefix ≥ 0x400 | yes (single-threaded) | handler reachable; **prefix bounded (~48 B)** → not live | code high, trigger low |
| 2 | `ksem_close` destroyed branch skips `closefd` (`0x80e6ccc8`) after `ksem_destroy` + `dup` | fd-table/ksem resource leak; sem kept alive by the fd reference | yes | yes (ksem family, no cap) | high (leak), low (impact) |
| 3 | `mname` (588) unprivileged `vm_map` naming + coalesce | reachable VM-map mutation; no OOB/free found (coalesce excludes submaps; names `strlcpy`-bounded) | n/a | yes (stub `0x1b170`, no gate) | medium (negative) |
| — | `getdents`/`getdirentries` fallback | audited safe | — | yes | high |
| — | `randomized_path` / path-strip helpers | audited safe | — | yes (confirmed) | high |

**Answer to the direct question: no, none of the three is a clean deterministic kernel write.**
Rank 1 is a clean deterministic *write shape* with a correctly sized, non-user-controlled length
source; rank 2 is a deterministic leak; rank 3 is a reachable but non-corrupting VM-map mutation.

---

## 10. Address index

```
shm/ksem prefix
  80a1c0d0 shm_open       80a1c191 cred+0x30+0x220   80a1c1c4 strlcpy
  80a1c560 shm_unlink     80a1c255 dst=buf+len       80a1c271 len=0x400-len
  80a1c284 copyinstr      80e6c4a0 ksem core         80e6c937 strlcpy
  80e6c961 dst=buf+len    80e6c965 len=0x400-len      80e6c978 copyinstr
  80e6c8e0 ksem_unlink    80b2b130/80b2b760 physhm_open/unlink (no prefix)
  80b663f0 strlcpy-returning-strlen helper

ksem lifetime
  80e6cc20 ksem_close     80e6cc7b flags&2 test      80e6cc8d closefd (named)
  80e6ccc8 fput-only destroyed branch                80e6ccd8 fdrop
  80e6d350 ksem_destroy   80e6d4b0 sem alloc         80e6d750 fo_close (dec/free)
  80e6ca20 unlink core    80e6d5c0 name-node insert

mname
  80ce1b40 handler        804dae50 vm_map_set_name wrapper
  804d2350 entry walk+strlcpy(entry+0x150,0x20)       804d0680 coalesce
  804d06ae test $0x43102 (excludes submaps)           804ceef0 entry free
  804daae0 name-range node insert

VFS
  80b05710 open / 80b05760 openat / 80b057b0 kern_openat / 80b05d00 openintr
  80802730 namei init / 80800c60 namei / 808ba200 vn_open
  8093bdd0 fd path store (copyinstr 0x400; malloc len+4; NUL at len+3)
  80b0a4f0 getdirentries / 80b0a7d0 readdir core / 80b049e0 copyout wrapper
  80b0acf0 getdents wrapper / 80b04df0 getfsstat / 80b047c0 statfs / 80b04a30 fstatfs
  809384a0 fstat / 80b07ac0 fstatat / 80b07730 stat / 80b077c0 kern_statat
  808bbb40 vn_stat (memset 0x78) / 80b07d20 readlink / 809a04a0 getcwd
  809a0650 getcwd core / 809a10d0 component copy
  80b095e0 timespec parse / 80b08e40 setattr / 80a117a0 pipe2
  80b069a0 linkat / 80b06e20 symlinkat / 80b0a1b0 renameat / 80b07110 unlinkat / 80b0a490 mkdirat

signals/threads
  80765a10 sigaction / 80767d60 sigaltstack / 80768580 sigqueue / 80766ed0 sigtimedwait
  80c17bb0 sigreturn / 80c17f70 set_fpcontext helper
  80640700 thr_create / 806407f0 thr_new / 80641550 thr_set_name / 80641670 thr_get_name

dead
  80b0b180 (semsys/msgsys/shmsys + 220..231 + kmq) -> 8076aa20 : SIGSYS + ENOSYS
  80cb31c0 set_uevt stub / 80c48080 test_debug_rwmem ENOSYS

loader (gated/bounded)
  806fef50 dl_get_list / 806ff3d0 dl_get_info / 80553cf0 dynlib_get_list
  80553d20 copyout_module_handle_list / 80553f90 dynlib_get_info / 80554130 fill_info
  80d50960 malloc(0x8002) / 8093a340 fd install
```

---

## 11. Coverage / suggested next steps

* The only remaining static lead in this scope with a *write* shape is the prefix underflow. To
  settle it on hardware it is enough to read the bytes at `*(td_ucred+0x30)+0x220` from a WebContent
  thread (e.g. via the confirmed `randomized_path` or a debug register path) and confirm the string is
  the fixed mount path. If a future build lets any user syscall write that object, rank 1 becomes live.
* `mname` deserves a dedicated diff against the Oct `J04018345` image: if Sony later added a
  coalesce-blocking flag or tightened the range check, that would confirm the entry/name path was
  considered dangerous.
* The `getdents` fallback is the only place in scope where a *kernel* buffer is populated by
  `VOP_READDIR` and then re-parsed; it is clean in 14.00, but it is worth a one-line diff check on any
  later build (the `0x80b0a692..0x80b0a76e` bounds).
* `dynlib_get_info`/`get_self_auth_info`/`get_authinfo` outputs are fully `memset`, so no stack/heap
  leak there. If the WebContent filter allows 593/607, they are safe.
