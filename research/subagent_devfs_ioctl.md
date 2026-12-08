# Devfs character-device `ioctl` audit — PS5 14.00 (`Neko.1400`)

**Scope:** `ioctl(2)` on the devfs character devices that sandboxed WebContent
holds — `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random` — i.e. the
`vnops fo_ioctl → cdevsw d_ioctl` path, and the random(4) command switch.

**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026 build, build root
`J03984597`). Unslid `TEXT_BASE 0xffffffff80210000`; file offset
`VA - 0xffffffff80210000 + 0x10000`. Syscall table: `dump/sysent_1400.csv`.
Ghidra project `dump/tmp_audit/proj` (“1400 Reverse Kernal”), decompiled with
`DecompList.java` (working copy of the project in `/tmp/opencode/ghproj`);
sites re-checked with `objdump -D -b binary -m i386:x86-64 -M intel`.

**Mode:** static only. No hardware, no source files modified, nothing committed.

**Confidence:** **[C]** = confirmed at instruction level in this image.
**[H]** = hypothesis / inference (name mapping, runtime reachability).

---

## Verdict — explicit none

There is **no size/struct mismatch and no kernel write** in this surface.

* The **random(4) ioctl switch has been removed** in 14.00. `random_ioctl` is a
  6-instruction stub: `FIONBIO`/`FIOASYNC` → `0`, everything else → `ENOTTY`.
  **No `RND*` code and none of the `RND*` command constants exist anywhere in
  the image** (byte scan, §6). The FreeBSD 11.4 `RNDGETENTCNT`/`RNDGETPOOL`/
  `RNDADDENTROPY`/`RNDSTIRARC4`/`RNDGETSRCNAME` family is simply not present.
* `/dev/null` and `/dev/zero` return **`ENOTTY`** for every unknown command, as
  expected. The return value is `ENOIOCTL` (`-3`) from the handler and is
  converted to `ENOTTY` (`0x19`) by the vnops ioctl wrapper.
* Each handler touches at most **4 bytes** of `data`, and only for commands
  whose encoded `ioctl` size is exactly 4. No handler takes a user length or
  pointer, and no handler switches on a masked command.
* The remaining devfs-reachable surface (`FIODGNAME`/`FIODTYPE`, handled
  generically before `d_ioctl`) is bounded and copyout-only (§4).
* Incidental: the same driver also creates `/dev/full` (same handlers as
  `/dev/zero`) and there is a separate Sony `/dev/rng` control device whose
  ioctl writes exactly the encoded 68 bytes. Both are noted in §8; neither is
  a candidate.

Ranked verdict is **“none”**; §8 lists the three lines of inquiry with their
residual (non-)risk.

---

## 1. Verified path: file → `fo_ioctl` → `cdevsw->d_ioctl`

| Layer | Address | Notes |
|---|---|---|
| `sys_ioctl` (syscall 54) | `0xffffffff806f59a0` | builds stack/heap buffer, **never passes size** to the handler |
| generic dispatch | `0xffffffff806f5ba0` | `FIOASYNC`/`FIONBIO` pre-handling, `fget`, CFI check, `call fo_ioctl` |
| vnode fileops (`vnops`) | `0xffffffff81d08190` | `fo_read +0x00`, `fo_write +0x08`, `fo_truncate +0x10`, **`fo_ioctl +0x18`**, `fo_poll +0x20`, `fo_kqfilter +0x28` |
| `fo_ioctl` thunk | `0xffffffff80468db8` | `jmp 0xffffffff806a7860` |
| **vnops `fo_ioctl`** | **`0xffffffff806a7860`** | devfs fast path: `fp->f_vnode` → `vnode+0x30` (cdev) → `cdev+0xb8` (`si_devsw`) → `devsw+0x38` (`d_ioctl`); `ENOIOCTL→ENOTTY` |
| devfs `d_open` wrapper | `0xffffffff806a6c40` | references `W:/Build/J03984597/sys/freebsd/sys/fs/devfs/devfs_vnops.c:0x490`; calls `finit(fp, …, vnops, cdev)` |
| `finit` | `0xffffffff8093a340` | `fp->f_data = cdev`, `fp->f_ops = &vnops (0xffffffff81d08190)` |

`0xffffffff806a7860` is the address to quote for the devfs `fo_ioctl`. It
calls the per-driver handler with the unchanged generic-layer buffer:

```c
/* 0xffffffff806a7860, decompiled, d_ioctl call at 0xffffffff806a79da */
uVar6 = (**(code **)(lVar7 + 0x38))          /* lVar7 = si_devsw       */
            (local_40, param_2, param_3,     /* cdev, cmd, data        */
             *(undefined4 *)((long)fp + 0x24),/* f_flag                */
             param_5);                       /* td                    */
...
uVar8 = 0x19;                                 /* ENOTTY                */
if (uVar6 != 0xfffffffd) uVar8 = uVar6;       /* ENOIOCTL -> ENOTTY    */
```

`local_40` (first arg) is the `struct cdev *`; `param_3` is the buffer built by
`sys_ioctl` (128-byte stack buffer for size < 0x81, `malloc(size)` for
size ≥ 0x81, or `&uap->arg[2]` for size 0). The wrapper does **not** add or
check a size. **[C]**

`kern_ioctl`’s two calls at `0x806f5bde`/`0x806f5bef`
(`FUN_8064cac0`/`FUN_8064d110`) are ktrace/audit record hooks, not policy
checks; the only gate is the Capsicum right check in `fget`
(`0xffffffff80938720`), initialised from a **fixed** rights mask
(`0x0400000000000080`) at `0x806f5c30` — it is not derived from the command
and the process holds the required right on its own descriptors. **[C]**

---

## 2. The four `cdevsw` instances

`struct cdevsw` in this kernel is the FreeBSD 11 layout confirmed from
`devfs_open` (`d_open +0x10`, `d_fdopen +0x18`) and from the handlers:
`+0x00 d_version`, `+0x04 d_flags`, `+0x08 d_name`, `+0x10 d_open`,
`+0x18 d_fdopen`, `+0x20 d_close`, `+0x28 d_read`, `+0x30 d_write`,
**`+0x38 d_ioctl`**, `+0x40 d_poll`, … All `d_*` slots are CFI jump thunks
(`e9 rel32; cc cc cc`) except where `0`.

| Node | Mode | `cdevsw` VA | `d_name` | `d_ioctl` thunk | **`d_ioctl` target** |
|---|---|---:|---|---:|---:|
| `/dev/null` | `0666` | `0xffffffff827909f8` | `0xffffffff814f18da` `"null"` | `0xffffffff804740c8` | **`0xffffffff80b1fcf0`** |
| `/dev/zero` | `0666` | `0xffffffff82790ab8` | `0xffffffff81574096` `"zero"` | `0xffffffff804740c0` | **`0xffffffff80b1fc90`** |
| `/dev/random` | `0644` | `0xffffffff8242c070` | `0xffffffff814b5f5a` `"random"` | `0xffffffff80473eb8` | **`0xffffffff808179d0`** |
| `/dev/urandom` | alias of `/dev/random` | same `0xffffffff8242c070` | same | same | **`0xffffffff808179d0`** |
| `/dev/full` (extra) | `0666` | `0xffffffff82790938` | `0xffffffff815069c5` `"full"` | `0xffffffff804740c0` | `0xffffffff80b1fc90` |

Other slots for reference:

| `cdevsw` | `d_read` | `d_write` | `d_poll` | `d_open` |
|---|---|---|---|---|
| null | `0xffffffff80b1fcd0` (→ `0xffffffff808e9e60`: `return 0`) | `0xffffffff80b1fce0` (`uio->uio_resid = 0`) | — | — |
| zero | `0xffffffff80b1fc10` (`zero_read`, 2 MiB zero region @ `0xffffffff837a0aa0`) | `0xffffffff80b1fce0` | — | — |
| full | `0xffffffff80b1fc10` | `0xffffffff80b1fc80` (`return ENOSPC 0x1c`) | — | — |
| random | `0xffffffff80817340` (`random_read`) | `0xffffffff80817600` (`random_write`) | `0xffffffff80817a00` (`random_poll`) | — |

**Creation sites** (confirming the name→`cdevsw` mapping):

* `0xffffffff80b1fb00` — combined `full`/`null`/`zero` modevent, three
  `make_dev_credf(MAKEDEV_CHECKNAME, &cdevsw, 0, NULL, 0, 0, 0666, "<name>")`
  calls at `0x80b1fb60`, `0x80b1fb96`, `0x80b1fbcc`; the returned cdevs are
  stored at `0xffffffff83db60c0` (full), `0xffffffff83db60c8` (null),
  `0xffffffff83db60d0` (zero). **[C]**
* `0xffffffff808172b0` — `random_modevent`:
  `make_dev_credf(…, &random_cdevsw 0xffffffff8242c070, …, 0644, "random")`
  at `0x808172fc`, cdev stored at `0xffffffff8392a120`, then
  `make_dev_alias(cdev, "urandom")` at `0x80817318` (helper
  `0xffffffff808ea900`). **`/dev/urandom` is the same cdev, same cdevsw and
  same `d_ioctl`.** **[C]**

---

## 3. Per-command audit

### 3.1 `random_ioctl` = `0xffffffff808179d0` (the whole function)

```asm
808179d0  push rbp
808179d1  mov  rbp,rsp
808179d4  movabs rax,0xffffffff7ffb9983
808179de  xor  ecx,ecx
808179e0  add  rax,rsi            ; rsi = cmd
808179e3  cmp  rax,2              ; cmd in {0x8004667d, 0x8004667e}
808179e7  mov  eax,0x19           ; ENOTTY
808179ec  cmovb eax,ecx           ; -> 0
808179ef  pop  rbp
808179f0  ret
```

| cmd | name | dir/size | handler action | verdict |
|---|---|---|---:|---|
| `0x8004667e` | `FIONBIO` | IN / 4 | `return 0`, no data access | safe |
| `0x8004667d` | `FIOASYNC` | IN / 4 | `return 0`, no data access | safe |
| everything else | — | any | `return ENOTTY (0x19)` | safe |

No `RND*` case exists. There is **no** user pointer, user length, `copyin`,
`copyout`, uninitialised-data path or privilege check in this function. **[C]**

> Note: `FIONBIO`/`FIOASYNC` are also half-handled in the generic dispatch
> (`0x806f5ba0` changes `file->f_flags` bits `0x04`/`0x40` and then *still*
> calls `fo_ioctl` with `data = &local_4c`, a 4-byte kernel local). Both halves
> are 4-byte accesses, so the encoded size is honoured. **[C]**

### 3.2 `zero_ioctl` = `0xffffffff80b1fc90` (`/dev/zero` and `/dev/full`)

```c
/* 0xffffffff80b1fc90 */
if (cmd == 0x8004667e) return 0;                       /* FIONBIO           */
if (cmd != 0x8004667d) return 0xfffffffd;              /* ENOIOCTL          */
return *(int *)data == 0 ? 0 : 0x16;                   /* FIOASYNC: EINVAL  */
```

| cmd | name | dir/size | handler action | verdict |
|---|---|---|---:|---|
| `0x8004667e` | `FIONBIO` | IN / 4 | `return 0` | safe |
| `0x8004667d` | `FIOASYNC` | IN / 4 | reads exactly 4 bytes `*data`; `0` or `EINVAL` | safe |
| everything else | — | any | `ENOIOCTL (-3)` → `ENOTTY (0x19)` | safe — **expected `ENOTTY` verified** |

The only read is `mov ecx,[rdx]`, i.e. 4 bytes, and the command encoding is
fixed at size 4 (the comparison is against the full 32-bit constant), so the
generic `copyin` has filled exactly those 4 bytes. **[C]**

### 3.3 `null_ioctl` = `0xffffffff80b1fcf0`

Same as `zero_ioctl`, plus one extra constant:

```asm
80b1fd08  mov  eax,0x80046485
80b1fd0d  cmp  rsi,rax
80b1fd10  jne  0xffffffff80b1fd31        ; -> ENOIOCTL
80b1fd12  xor  edi,edi
80b1fd14  xor  esi,esi
80b1fd16  mov  rdx,r8                    ; td
80b1fd19  pop  rbp
80b1fd1a  jmp  0xffffffff809f39a0        ; mov eax,1; ret
```

| cmd | name | dir/size | handler action | verdict |
|---|---|---|---:|---|
| `0x8004667e` | `FIONBIO` | IN / 4 | `return 0` | safe |
| `0x8004667d` | `FIOASYNC` | IN / 4 | reads 4 bytes; `0` / `EINVAL` | safe |
| `0x80046485` | `_IOW('d',133,4)` = `DIOCSKERNELDUMP` **[H]** | IN / 4 | tail-calls `0xffffffff809f39a0` = `mov eax,1; ret` (ignores data) | safe — returns `1` |
| everything else | — | any | `ENOIOCTL (-3)` → `ENOTTY` | safe — **expected `ENOTTY` verified** |

The `0x80046485` naming is inferred, but confirmed indirectly: the only other
reference in the image is the GEOM disk ioctl handler at
`0xffffffff80d046d6`, whose case body passes the string **`"GEOM::kerneldump"`**
(`0xffffffff8154749c`) to `0xffffffff80c54290`. `/dev/null` accepting it and
returning `1` is a Sony stub quirk, not a memory operation. **[C for constant
and behaviour, H for the FreeBSD name]**

---

## 4. Generic devfs commands handled *before* `d_ioctl`

`0xffffffff806a7860` intercepts three constants for **every** devfs cdev,
including the four in scope. These do not reach `d_ioctl`.

| cmd | name | dir/size | behaviour |
|---|---|---|---:|
| `0x80106678` | `FIODGNAME` | IN / `0x10` | `struct fiodgname_arg { int len; char *buf; }`; resolves the cdev name, `len+1 <= user len` check, then `copyout(name, buf, strlen+1)`. Copyout only, bounded. |
| `0x4004667a` | `FIODTYPE` | OUT / 4 | writes 4 bytes: `*(u16 *)(si_devsw + 4)` (`d_flags`) into the buffer. |
| `0x20007461` | `TIOCSCTTY` | VOID / 0 | reached **only if `d_ioctl` returned 0**; null/zero/random all return `ENOTTY`/`ENOIOCTL` for it, so the session/ctty code at `0x806a7a07` is unreachable through these devices. |

`FIODGNAME` source lengths are `5`/`5`/`7`/`8` bytes for `"null"`/`"zero"`/
`"random"`/`"urandom"`; there is no uninitialised byte (the NUL is included)
and no over-copy. `FIODTYPE` writes 4 bytes into a 4-byte command. **[C]**

---

## 5. Why the generic-layer size class cannot fire on these devices

The generic layer (re-verified in `dump/ghidra_out/syscalls/sys36_ioctl.c`):

```
size = (cmd >> 16) & 0x1fff
size == 0       -> data = &uap->arg[2] on the kernel stack
size <  0x81    -> data = 128-byte stack buffer, *not zeroed*
size >= 0x81    -> data = malloc(size, M_WAITOK)        (flag 2, not M_ZERO)
IOC_IN          -> copyin(user, data, size)
IOC_OUT (no IN) -> bzero(data, size)
ret = fo_ioctl(fp, cmd, data, td)                       /* no size argument */
ret == 0 && IOC_OUT -> copyout(data, user, size)
```

The three audit classes from `research/ioctl_audit.md` §2 therefore require:

1. **masked command switch** — none: every comparison above is against the
   full 32-bit constant (`cmp rsi, imm32`), so the encoded size is fixed;
2. **fixed write larger than encoded size** — none: the maximum write is the
   4-byte `FIONBIO`/`FIOASYNC`/`FIODTYPE` store, and every one of those
   commands encodes size 4;
3. **`size == 0` user-pointer dereference** — none: size-0 commands are never
   matched by a handler and get `ENOTTY` without touching `data`.

For any command with size ≥ 0x81 (e.g. a fabricated `0x808172xx` group-`'r'`
command), `malloc(size)` is not zeroed, but no handler in this path reads or
writes the buffer, so the `copyout(size)` (only under `IOC_OUT`) returns either
the user’s own `IOC_INOUT` bytes or the generic `bzero` result. **No
uninitialised heap/stack disclosure and no overflow.** **[C]**

---

## 6. `RND*` enumeration — the family is absent from the image

The FreeBSD 11.4 random(4) ioctl constants were searched as raw little-endian
32-bit immediates over the **entire 47.6 MB ELF** (`.text`, `.rodata`, `.data`):

| constant | value | occurrences |
|---|---:|---:|
| `RNDGETENTCNT` | `0x40047264` | **0** |
| `RNDADDTOENTCNT` | `0x80047265` | **0** |
| `RNDGETPOOL` | `0x40087266` | **0** |
| `RNDADDENTROPY` | `0x80107267` | **0** |
| `RNDZAPENTCNT` | `0x20007268` | **0** |
| `RNDCLEARPOOL` | `0x2000726a` | **0** |
| `RNDSTIRARC4` (legacy) | `0x2000726b` | **0** |
| `RNDGETSRCNAME` (12.x) | `0xc010726c` | **0** |
| `RNDRESEEDCRNG` | `0x2000726d` | **0** |

This is corroborated by the code: the only `d_ioctl` of the only `cdevsw`
named `"random"` is the stub in §3.1. The driver is otherwise the normal
FreeBSD 11.4 random(4) (`random_read`/`random_write` drive the Yarrow pool via
`"randseed"`/`"randwr"`, 16 KiB chunks), but the ioctl switch was replaced with
`FIONBIO`/`FIOASYNC`/`ENOTTY`. **No `RND*` audit surface exists on 14.00.** **[C]**

Consequently the questions “does a random command take a user length/pointer”
and “is there a size mismatch between the encoded `cmd` and the struct copied”
have the answer **no**, trivially: no such command exists.

---

## 7. Sandbox reachability

| Fact | Status |
|---|---|
| `ioctl` syscall (54) reachable | **confirmed** (`research/ws3_network.md`, `KERNEL_ROADMAP.md` §4) |
| `/dev/null` open | **confirmed** — fd `12` (`PHASE1_REPORT.md` §3.3) |
| `/dev/zero` open | **confirmed** — fd `8` |
| `/dev/urandom` open | **confirmed** — fd `9` |
| `/dev/random` open | **confirmed** — fd `5` |
| devfs ioctl not credential-gated | **[C]** — the bit-62 predicate lives only in `soo_ioctl` (`0x805fc611`); nothing equivalent exists in `0x806f5ba0`/`0x806a7860` |
| device node permissions | `0666` for null/zero/full, `0644` for random (read is enough for `ioctl`) |
| per-command reachability | **[C]** — all commands in §3 are matched on the full 32-bit value and require no extra rights |

So the **commands are reachable**, but they are inert. (There is no probe file
for devfs ioctl; the reachability claim is static plus the confirmed open
fds. Any future runtime check only needs `ioctl(fd, 0x8004667d, &zero)` for the
handlers and `ioctl(fd, 0x4004667a, &v)` for `FIODTYPE`.)

---

## 8. Ranked verdict

**No candidate. Explicit none.** The three lines of inquiry, with residual
risk:

| Rank | Surface | Class | Reachability | Confidence |
|---:|---|---|---|---|
| 1 | **`/dev/random` + `/dev/urandom` `random_ioctl`** (`0xffffffff808179d0`) | ioctl switch replaced by a stub; `RND*` family absent image-wide | open fd 5/9, unprivileged | **[C]** safe |
| 2 | **`/dev/null`** (`0xffffffff80b1fcf0`) / **`/dev/zero`** (`0xffffffff80b1fc90`) | exact 4-byte `FIONBIO`/`FIOASYNC` handling, `ENOIOCTL→ENOTTY`; null also answers `0x80046485` with `1` | open fd 12/8, unprivileged | **[C]** safe |
| 3 | **generic devfs pre-dispatch** (`FIODGNAME 0x80106678`, `FIODTYPE 0x4004667a` in `0xffffffff806a7860`) | bounded copyout / 4-byte flag read; `TIOCSCTTY` unreachable because `d_ioctl` never returns 0 for it | same fds | **[C]** safe |

Residual notes that are *not* candidates:

* `0x80046485` (`_IOW('d',133,4)`, `DIOCSKERNELDUMP`) on `/dev/null` returns
  `1` and ignores `data`. Cosmetic stub only. **[C]**
* `FIOASYNC` on null/zero returns `EINVAL` for a non-zero argument **after**
  the generic layer already changed `file->f_flags`; the flag can therefore be
  set while the ioctl reports failure. File-flag semantics only, no memory
  effect. **[C]**
* **`/dev/full`** exists (`0xffffffff82790938`, mode `0666`) and shares
  `zero_ioctl`. Not in the confirmed fd set, but same inert handler. **[C]**
* **`/dev/rng`** — a separate Sony cdevsw at `0xffffffff82787448` (`"rng"`,
  no read/write, `d_ioctl = 0xffffffff80aa9160`), created by
  `make_dev_credf`-style call at `0x80aa9102` with `mov r8d,0x124` (mode
  `0444` **[H]**) at `0x80aa90f2`. Its two commands are
  `_IOR('S',1,68)` `0x40445301` and `_IOR('S',2,68)` `0x40445302`, and it
  writes **exactly 68 bytes** in both cases:
  `0x40445301`: `u32 0` @0 + eight 8-byte `rdrand` values @4/12/…/60;
  `0x40445302`: `u32 0` @0 + three 20-byte blocks @4/@24/@44 (each filled by
  `0xffffffff80e0c4f0` into a 20-byte local) + a 4-byte tail @64.
  Both match the encoded size exactly, both are `IOC_OUT` (so the generic
  layer zeroes first), and both fit the 128-byte stack buffer. If `/dev/rng`
  is visible in the sandbox, it is a *new* 68-byte-copyout surface worth a
  one-line visibility probe — but it is **memory-safe as written**.
  Reachability is **unproven** (it is not in the confirmed open list, and
  `getdents("/dev")` output in `PHASE1_REPORT.md` is truncated). **[C for the
  code, H for the mode/reachability]**

The correct conclusion for Phase 2 gate P2-A1 is that the devfs ioctl lane
yields **no mismatch**; P2-A2 (reassess) applies. Do not spend a boot on
devfs ioctl fuzzing.

---

## 9. Negative results and method notes

* **No masked command switch** anywhere in this path: all three handlers and
  the `FIODGNAME`/`FIODTYPE`/`TIOCSCTTY` intercepts compare the full 32-bit
  command. **[C]**
* **No handler receives a size**, and none needs one: on the four in-scope
  devices every access width equals the encoded size (4), and the largest
  fixed write is 4 bytes. **[C]**
* **`ENOTTY` verified for `/dev/null` and `/dev/zero`**: the handler returns
  `ENOIOCTL (-3)`; the wrapper at `0x806a79f7`–`0x806a7a00` maps it with
  `cmp r14d,0xfffffffd / mov eax,0x19 / cmovne eax,r14d`. **[C]**
* **`/dev/urandom` is an alias**, not a separate device: one
  `make_dev`, one `make_dev_alias("urandom")`, one `cdevsw`, one `d_ioctl`. **[C]**
* **No uninitialised copyout**: the generic layer `bzero`s `IOC_OUT`-only
  buffers, copies the full `size` for `IOC_IN`/`IOC_INOUT`, and the handlers
  write nothing into buffers they did not fully define. **[C]**
* **Method caveat:** VAs are unslid. The Ghidra project’s function boundaries
  in `dump/ghidra_out/functions.csv` are unreliable around
  `0xffffffff806a7xxx` (one entry spans `0x805044f0..0x806e3d33`); all
  addresses quoted here come from fresh decompilation with
  `DECOMP_ADDRS` and were re-checked in `objdump` on the extracted slice.
  The `devfs_ioctl`/`vnops` identification rests on the
  `devfs_vnops.c:0x490` string in `devfs_open` (`0xffffffff806a6c40`), the
  `vnops` table reference at `0xffffffff806a6e1f`, and the `d_ioctl` call
  shape; the `cdevsw` layout is independently pinned by `d_open +0x10` /
  `d_fdopen +0x18` in `devfs_open` and by the `/dev/full` `ENOSPC` write
  handler at `0xffffffff80b1fc80`. **[C]**
