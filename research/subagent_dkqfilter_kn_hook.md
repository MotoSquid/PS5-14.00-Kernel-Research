# `d_kqfilter` / `kn_hook` lifetime audit — PS5 14.00 kernel

**Date:** 2026-12-06
**Target:** retail 14.00 `dump/kernel_1400/kernel_1400.elf`
**Image mapping:** text `0xffffffff80210000` @ file `0x10000`; data
`0xffffffff80ef0000` @ file `0xcf0000`; bss/data `0xffffffff81c95000` @ file
`0x1a95000` (inside `LOAD` filesz `0x12dcc28`). Addresses below are **static
link-time VAs**; the retail kernel is KASLR-slid at boot, but every relative
offset and every address inside the image is valid. No slide is assumed.
**Scope:** read-only static audit. No hardware, no commits, no uploads, no file
outside `research/` touched. Existing audits are referenced, not duplicated.

---

## 0. Verdict

**No 14.00 `d_kqfilter` entry satisfies all three requirements
(WebContent-openable, close/invalidate frees the kn_hook object while a knote
survives, f_event dereferences it at an attacker-influenced offset).**

Two structural facts close the lane:

1. **Every per-open `cdevpriv` filter is protected by the knote's own file
   reference.** `kqueue_register` stores the target `struct file *` in
   `kn+0x60` and owns an fget reference; `knote_drop` fdrop's it. Therefore a
   user `close(fd)` cannot reach `d_close`/the cdevpriv destructor while the
   knote is alive. For these devices a *second* fd has a *different*
   `cdevpriv`, so there is no cross-fd free either.
2. **Every per-unit/global filter uses a static BSS softc that `d_close` never
   frees.** The only exception, `deci5_tty_in`'s EVFILT_WRITE slot, is a shared
   per-pid BSS record that `close` *invalidates* (destroys its callout/knlist
   and marks the pid free) but does not free; its `f_event` reads a fixed
   `[slot+8]` pointer and fixed `+0x30` lock, not an attacker offset.

The closest reachable shape is `deci5_tty_in` EVFILT_WRITE (the only
WebContent-openable shared `kn_hook` that a close invalidates). It is a
potential panic/hang oracle, **not** a read/write primitive, and is named as
the single next surface in §5.

The prior T4 note's "`hmd2_*` all thunk to one global-wait-channel helper" is
**incomplete**: only `hmd2_cmd` does. `hmd2_reloc/track/leddet/image/gen_data/
slam_trace` all install a real per-open `kn_hook` via `devfs_get_cdevpriv`.
They are still closed for the reason in (1), not because they lack a hook.

---

## 1. Method

* Parsed the three `PT_LOAD` headers (base/offset above), then scanned the
  writable load segment for the `D_VERSION_03` signature `0x17122009`, read
  `cdevsw+0x08` (`d_name`), `+0x10/+0x20/+0x28/+0x30/+0x38/+0x60`
  (`open/close/read/write/ioctl/kqfilter`), and resolved every `jmp rel32`
  thunk with capstone. This reproduces **28** entries with a non-NULL
  `d_kqfilter` (out of 152 `cdevsw` records in this image).
* For each filter: disassembled the real `kqfilter`, recorded the
  `kn+0x68` (`kn_fop`) and `kn+0x70` (`kn_hook`) stores, read the filterops at
  `kn_fop`, resolved `f_detach`/`f_event`, then disassembled `f_event` and the
  matching `d_close`.
* `kn` layout used here: `kn+0x38` filter, `kn+0x40` data, `kn+0x60` file,
  `kn+0x68` fops, `kn+0x70` hook, `kn+0x78` hookid. This matches the prior
  EVFILT-15 work in `research/subagent_evfilt_single_kevent.md`.
* Reachability is taken from probe214's jail `/dev` listing
  (`host.log:41908`) and `research/subagent_device_gates.md` §2/§3, not from
  section-4 modes alone.

Confidence tags: **[C]** instruction-level confirmed in this image; **[H]**
inference from layout/FreeBSD-11 semantics; **[X]** previously confirmed on
hardware and cited, not re-run.

---

## 2. Per-candidate table

`kq` is the real target (thunk resolved). `f_event` is the real target (thunk
resolved). "hook" is what is written at `kn+0x70`.

| # | cdevsw / node | kqfilter | hook write | f_event deref of hook | close / free of hook | perms / jail | WebContent | verdict |
|---:|---|---|---|---|---|---|---|---|
| 1 | `devctl` | `0xffffffff804c1360` | **none** (`kn+0x68` only, fops `0xffffffff81cd4340`; enqueue on global `0xffffffff82f98810`) | `0xffffffff804b9d90`: global counter only | `0xffffffff804c1050`: resets globals; no free | absent from jail; root-only | **no** | no hook, no UAF |
| 2 | `auditpipe` | `0xffffffff8074f320` | `devfs_get_cdevpriv()` -> per-open `0x120` softc | `0xffffffff8074fb10`: `[hook+0xb0]`, `[+0xb8]`, `[+0xbc]` | `d_close = NULL`; cdevpriv dtor frees at **fdrop** | absent | **no** | per-open; knote holds file ref ([C]) |
| 3 | `pltauth0/1` | `0xffffffff807f98d0` | **none** (`kn+0x68` only) | `0xffffffff807f9b40`: global | `0xffffffff807f93c0`: cred check only | absent | **no** | no hook |
| 4 | `ttydev` / `ttyconsdev` | `0xffffffff80838410` | `[cdev+0xa8]` per-unit tty softc | `0xffffffff808388b0`: `[hook+0x38]`, `[+0x64]`, `[+0x60]` | `0xffffffff80837dc0`: flags/refcount, `knlist_clear`; softc not freed | ttydev absent; `console` 0600 | **no** | static softc |
| 5 | `deci5_tty_out` | `0xffffffff8089b230` | `[cdev+0xa8]` per-unit static softc, both filters | `0xffffffff8089b2b0` / `0xffffffff8089b320`: **globals only; never reads `kn+0x70`** | `0xffffffff8089ab70`: per-unit counters, no free | `deci_tty2..14,a0,b0,c0` present 0666 | **yes** | no hook deref |
| 6 | `deci5_tty_in` | `0xffffffff808a1ef0` | READ: `[cdev+0xa8]` static softc. WRITE: per-pid BSS slot `0xffffffff83b437b8 + n*0x90` | READ `0xffffffff808a2120`: scans global table, **ignores hook**. WRITE `0xffffffff808a20a0`: lock `[hook+0x30]`, `rdi=[hook+8]`, `call 0xffffffff80a27500` (u32 load) | `0xffffffff808a1970`: pid=-1, destroy callout `hook+0x40`, zero knlist `hook+0x50..+0x78`; **does not free slot or clear `+8`** | `deci_stdin` present 0666 (write-open needs cap62) | **yes** (read open; EVFILT_WRITE armable statically) | closest; fixed offsets, no free, no attacker pointer |
| 7 | `hmd2_cmd` | `0xffffffff808dbd30` -> `0xffffffff80e0a550` | **none** (`kn+0x68` only, enqueue on global) | `0xffffffff80e0a9b0`: global | open/close `xor eax,eax; ret` | `hmd2_cmd` present 0666 | **yes** | no hook |
| 8 | `hmd2_reloc` | `0xffffffff8080e480` | `devfs_get_cdevpriv()` -> per-open ctx | `0xffffffff8080ed30`: `[hook+0x48]` byte, `[hook+8]` qword vs global | open sets cdevpriv (`0x8080e00e` -> `0x806a46d0`); dtor frees at **fdrop**; close is real, not xor | `hmd2_reloc` present 0666 | **yes** | per-open; knote holds file ref ([C]) |
| 9 | `hmd2_track` | `0xffffffff80bedc80` | `devfs_get_cdevpriv()` per-open | `0xffffffff80bee610`: `[hook+0x48]`, `[hook+8]` | cdevpriv dtor at fdrop; close `0xffffffff80bed6d0` | present 0666 | **yes** | same as #8 |
| 10 | `hmd2_leddet` | `0xffffffff809cbf50` | `devfs_get_cdevpriv()` per-open | `0xffffffff809cc8c0`: `[hook+0x58]`, `[hook+8]` | cdevpriv dtor at fdrop; close `0xffffffff809cbb60` | present 0666 | **yes** | same as #8 |
| 11 | `hmd2_image` | `0xffffffff809b1210` | `devfs_get_cdevpriv()` per-open | `0xffffffff809b1e30`: `[hook]` dword, `[hook+0xa8]` qword | cdevpriv dtor at fdrop; close `0xffffffff809b0170` | present 0666 | **yes** | same as #8 |
| 12 | `hmd2_gen_data` | `0xffffffff80cf8490` | `devfs_get_cdevpriv()` per-open | `0xffffffff80cf91f0`: `[hook+0x48]`, `[hook+8]` | cdevpriv dtor at fdrop; close `0xffffffff80cf7ef0` | present 0666 | **yes** | same as #8 |
| 13 | `hmd2_slam_trace` | `0xffffffff8094efd0` | `devfs_get_cdevpriv()` per-open | `0xffffffff8094f7f0`: `[hook+8]` qword vs global | cdevpriv dtor at fdrop; close `0xffffffff8094ece0` | present 0666 | **yes** | same as #8 |
| 14 | `dead` | `0xffffffff808eba70` | **none** (stub) | stub | `0xffffffff808eb9e0` stub | absent | **no** | no hook |
| 15 | `mbus` | `0xffffffff8090db70` | **none** (`kn+0x68` only) | `0xffffffff8090dca0`: global counters | `0xffffffff8090d580`: `xor eax,eax; ret` | absent | **no** | no hook |
| 16 | `mbus_av` | `0xffffffff8090df60` | **none** (`kn+0x68` only, global enqueue) | global | no-op | absent | **no** | no hook |
| 17 | `bt` | `0xffffffff80a5ee70` | `devfs_get_cdevpriv()` per-open `0x1a0` ctx | `0xffffffff80a5f910`: `[hook+0x6c]` dword | `d_close` no-op; dtor frees at fdrop | node 0666 but **open FAIL** (`0x80a5e5f1` -> `0x80811260`, WebContent authid in set [X]) | **no** | open gate |
| 18 | `zlib` | `0xffffffff80a990b0` | `[cdev+0xa8]` **global static** softc | `0xffffffff80a99740`: lock `[softc+0x20]`, `[softc+0x80]`, then `[[softc+0x80]+0x20]` -> `kn+0x40` | `0xffffffff80a98700`: waits `inflight`, unwires, clears flag; **no free** (no `free`/`uma_zfree` call) | `sce_zlib` 0666 | **yes** | no free |
| 19 | `hmd_cmd` | `0xffffffff80c16f00` | **none** (`kn+0x68` only, global) | `0xffffffff80c17010`: global | no-op | present 0666 | **yes** | no hook |
| 20 | `luke` (`camera`) | `0xffffffff80cd6d70` | `devfs_get_cdevpriv()` per-open `0x70` ctx | `0xffffffff80cd7620`: `[hook+0x60]`, `[hook+0x68]` | `0xffffffff80cd4240`: global lock/refcount only; dtor frees at fdrop | `camera` 0666 | **yes** | per-open; file ref |
| 21 | `pass` | `0xffffffff80d6faf0` | `[cdev+0xa8]` global static softc | `0xffffffff80d70b10`: `[[softc+0x28]+0x5d0] != 0` only (no deref of the list node) | `0xffffffff80d6f5c0`: `uma_zfree`s nodes at `[obj+0x5d0]/[+0x5a0]/[+0x5b0]`; softc not freed | absent | **no** | static softc; f_event only tests a flag |
| 22 | `log` | `0xffffffff80e35ac0` | `kn+0x68` only; **`kn+0x70 = 0`** | `0xffffffff80e35c80`: global | `0xffffffff80e35770`: resets globals | absent | **no** | hook is NULL |
| 23 | `mp4_dump_for_syscore` | `0xffffffff80e5b980` | `[cdev+0xa8]` per-unit static softc | `0xffffffff80e5b9f0`: `[softc+0x4ec]`, `[softc+0x760/0x768]` | `0xffffffff80e5b530`: no free | absent (`mp4/dump`) | **no** | static softc |
| 24 | `mp4_dump_for_decid` | `0xffffffff80e5be00` | `[cdev+0xa8]` per-unit static softc | `0xffffffff80e5be70`: `[softc+0x4ec]`, `[softc+0x860]` | `0xffffffff80e5bb00`: no free | absent (`mp4/dump`) | **no** | static softc |
| 25 | `usbdev` | `0xffffffff80ecf090` | `devfs_get_cdevpriv()` per-open ctx | `0xffffffff80ed0fd0`: `[hook+0xf0]`, `[+0x129]`, `[+0x11f]`, `[+0x120]`, `[+0x108]`, `[[hook+0xa0]+0x20]` indirect call | `d_close = NULL`; dtor frees at fdrop | ugen nodes present, cap-gated | **no** | per-open; file ref |
| 26 | `ctrlp` | `0xffffffff80ed6df0` | **none** (`kn+0x68` only, global channel) | `0xffffffff80ed6f00`: global | `0xffffffff80ed6b50`: cred check | absent | **no** | no hook |

(`pltauth1` shares `pltauth0`; `ttyconsdev` shares `ttydev`; `mbus_av` was
split out because its kqfilter is a different helper.)

---

## 3. Load-bearing instruction evidence

### 3.1 The static-softc rows (zlib is the representative)

`zlib` `d_kqfilter` `0xffffffff80a990b0`:

```
80a990c7  4c 8b b7 a8 00 00 00   mov r14,[rdi+0xa8]      ; cdev->si_drv1 = global softc
80a990e5  48 8d 05 44 dc ce 01   lea rax,[rip+0x1cedc44] ; filterops 0xffffffff82786d30
80a990f4  49 89 44 24 68         mov [r12+0x68],rax      ; kn_fop
80a990f9  4d 89 74 24 70         mov [r12+0x70],r14      ; kn_hook = softc, no ref
80a990fe  49 83 c6 48            add r14,0x48
80a99102  4c 89 f7               mov rdi,r14
80a99105  e8 e6 31 a8 ff         call 0xffffffff8051c2f0 ; knote_enqueue(softc+0x48, kn, 1)
```

`f_event` `0xffffffff80a99740`:

```
80a9974b  4c 8b 67 70      mov r12,[rdi+0x70]       ; kn_hook
80a9975a  4d 8d 74 24 20   lea r14,[r12+0x20]
80a99762  e8 99 5b c3 ff   call mtx_lock
80a9976f  49 8b 84 24 80 00 00 00  mov rax,[r12+0x80]   ; completed list head
80a9977c  48 8b 40 20      mov rax,[rax+0x20]       ; first job +0x20
80a99785  49 89 47 40      mov [r15+0x40],rax       ; kn_data
```

`zlib_close` `0xffffffff80a98700` call set (whole function scanned):

```
806cf300/806cf8a0  lock/unlock
80e2ebe0           log
804d69b0 (x2)      vm_map_unwire
80a002f0/80a00a60/80ec4900  assert/panic helpers
```

There is **no** `0xffffffff80e31770` (`free`) and **no** `0xffffffff80644ab0`
(`uma_zfree`) in `zlib_close`. The softc is BSS (`DAT_83d5f090`, unit 0) and
never released. `mp4_*`, `pass`, `tty`, and `deci5_*` follow the same pattern:
`kn_hook = [cdev+0xa8]` (a static per-unit softc), and their closes free
sub-objects at most, not the object `kn_hook` points at.

`devctl` is a different negative: its kqfilter writes **only** `kn+0x68`:

```
804c1372  48 8d 05 c7 2f 81 01  lea rax,[rip+0x1812fc7]  ; fops 0xffffffff81cd4340
804c1379  48 8d 3d 90 74 ad 02  lea rdi,[rip+0x2ad7490]  ; global 0xffffffff82f98810
804c1384  48 89 46 68           mov [rsi+0x68],rax       ; kn_fop
804c1388  e8 63 af 05 00        call knote_enqueue(global)
```

`kn+0x70` is never written, so `kn_hook` stays 0; its `f_event`
`0xffffffff804b9d90` reads a global counter and never touches `kn+0x70`.
The prior claim that devctl stores "kn_hook-like state" is not supported by
this kqfilter (the close still resets globals, but there is no hook).

### 3.2 `deci5_tty_in` — the only shared hook a close invalidates

Node: `deci_stdin`, created by `0xffffffff808a1583..` with
`make_dev_credf(..., cdevsw 0xffffffff82434ed0, ..., mode 0x1b6 /*0666*/,
"deci_stdin")`. Present in probe214.

WRITE filter (`EVFILT_WRITE`, `kn+0x38 == 0xfffe`) kqfilter
`0xffffffff808a1ef0`:

```
808a1f40  48 8b 1d 71 18 2a 03  mov rbx,[rip+0x32a1871]  ; table 0xffffffff83b437b8
808a1f5a  46 39 24 2b           cmp [rbx+r13],r12d        ; slot pid == current pid
808a1fa9  ...                   found:
808a1fad  49 01 dd              add r13,rbx               ; entry = table + off
808a1fc0  4d 89 6c 24 70        mov [r12+0x70],r13        ; kn_hook = BSS slot
808a1fc5  49 89 44 24 68        mov [r12+0x68],rax        ; fops 0xffffffff82434f90
808a1fd5  ...                   knote_enqueue(entry+0x50, kn)
```

WRITE `f_event` `0xffffffff808a20a0`:

```
808a20ab  4c 8b 7f 70      mov r15,[rdi+0x70]       ; hook = BSS slot
808a20bb  4d 8d 67 30      lea r12,[r15+0x30]
808a20c2  e8 ...           call mtx_lock(r15+0x30)
808a20c7  49 8b 7f 08      mov rdi,[r15+8]          ; fixed +8 pointer
808a20cb  e8 30 54 18 00   call 0xffffffff80a27500 ; returns *(u32*)rdi
808a20e9  41 be 01 00 00 00 mov r14d,1
808a20ef  48 89 43 40      mov [rbx+0x40],rax       ; kn_data
```

`deci5_tty_in` `d_close` `0xffffffff808a1970` (runs on any fd of the same pid;
`fflag & FWRITE` returns early):

```
808a19ba  47 39 74 3c b0   cmp [r12+r15-0x50],r14d  ; slot pid == pid
808a19e6  ... found:
808a19ef  e8 7c 5f e5 ff   call 0xffffffff806f7970  ; destroy callout at entry+0x40
808a19f7  e8 d4 ac c7 ff   call 0xffffffff8051c6d0  ; zero knlist entry+0x50..+0x78
808a19ff  43 c7 44 3c b0 ff ff ff ff  mov [entry],-1  ; free the pid slot
```

The slot table is itself allocated once at driver init
(`0xffffffff808a15d1: mov edi,0x4800; call 0xffffffff80b641f0`) and each
`0x90`-byte slot is carved with `mtx_init` at `slot+0x30` and a queue pointer
at `slot+8` (`0xffffffff808a1622 call 0xffffffff80a27300; store [r13+r12-0x28]`).
That `slot+8` queue is a boot/attach-time object, **not** a user pointer.

`0xffffffff8051c6d0` only zeroes `[rdi]`, `[rdi+8]`, `[rdi+0x10]`,
`[rdi+0x28]`; here `rdi = entry+0x50`, so it does **not** touch `entry+8`.
`0xffffffff806f7970` drains a callout/list rooted at `entry+0x40`; no path in
the close writes or frees `entry+8`. So after close:

* the slot is logically free (`pid = -1`),
* `kn_hook` on a surviving fd still points at the static slot,
* `f_event` still loads `[slot+8]` — a fixed kernel pointer installed at
  driver init, never a user value.

A later `open()` may re-take the same `pid = -1` slot, but the reuse path
(`0xffffffff808a18c4..`) writes only `slot+0`, `slot+0x10`, `slot+0x38`,
zeroes `slot+0x40..+0x90` and re-inits the `+0x50` knlist; it never rewrites
`slot+8`. There is therefore no free-and-reclaim window on the pointer that
`f_event` reads.

`0xffffffff80a27500` is a one-instruction u32 load:

```
80a27500  8b 07   mov eax,[rdi]
80a27507  c3      ret
```

So this is a fixed-pointer, 4-byte read at best; it is not an arbitrary read
and does not become one on close. `d_write` (`0xffffffff808a1bb0`) itself
requires cap-62 (`0x808a1be1 call 0xffffffff80810f20`; `je` -> EPERM), so
WebContent cannot repoint `[slot+8]` through the write path. `open` with
`FWRITE` is likewise cap-62-gated (`0x808a1682 test sil,2; jne 0x808a1865`,
then `0x808a186c call cap62`), but `O_RDONLY` is not, which is why the
EVFILT_WRITE arm is the only reachable cross-fd test.

### 3.3 The `cdevpriv` family — real hook, but same-file lifetime

Six `hmd2_*` filters (`reloc`, `track`, `leddet`, `image`, `gen_data`,
`slam_trace`), plus `luke`, `auditpipe`, `bt`, and `usbdev`, use
`0xffffffff806a4690` (`devfs_get_cdevpriv`) and store its result in
`kn_hook`. Example `hmd2_reloc` kqfilter `0xffffffff8080e480`:

```
8080e4a0  e8 eb 61 e9 ff   call 0xffffffff806a4690  ; devfs_get_cdevpriv(&out)
8080e4c3  48 89 43 68      mov [rbx+0x68],rax       ; kn_fop 0xffffffff8242a740
8080e4cb  48 89 7b 70      mov [rbx+0x70],rdi       ; kn_hook = per-open ctx
8080e4d3  e8 18 de d0 ff   call knote_enqueue(ctx+0x10, kn, 0)
```

Its `d_open` (`0xffffffff8080df20`) does call `devfs_set_cdevpriv`:

```
8080e00e  e8 bd 66 e9 ff   call 0xffffffff806a46d0  ; set_cdevpriv(ctx, dtor)
```

`0xffffffff806a46d0` allocates a `0x28`-byte cdevpriv node, stores
`node+0x08 = ctx`, `node+0x10 = dtor`, and links it through the current
`struct file` (`[td->td_fpop+0x38]`). `0xffffffff806a47c0` is the
destroy side: it calls `[node+0x10]([node+0x08])` and frees the node. That
destructor is what frees the per-open context.

**Why close cannot free it under a live knote.** `kqueue_register` gives the
knote an owned file reference:

```
8051ad5b  48 8b 45 b8        mov rax,[rbp-0x48]      ; fget result
8051ad63  48 89 df           mov rdi,rbx
8051ad66  48 89 43 60        mov [rbx+0x60],rax      ; kn_fp = struct file *
...
8051ae16  49 8b 44 24 60     mov rax,[r12+0x60]      ; error path
8051ae1b  b9 ff ff ff ff     mov ecx,-1
8051ae20  f0 0f c1 48 28     lock xadd [rax+0x28],ecx ; f_count--
8051ae28  75 11              jne ...
8051ae2a  ...                call fdrop
```

`knote_drop` (`0xffffffff8051c940`) frees the knote and does the matching
`fdrop` (documented in `research/subagent_evfilt_single_kevent.md`, and the
error path above proves the reference is owned). A user `close(fd)` drops only
the fd's reference; the knote's reference keeps the `struct file` — and hence
its `cdevpriv` — alive until the knote itself is dropped. The file is also
linked into the per-fd knlist:

```
8051fc0d  48 8b 43 30        mov rax,[rbx+0x30]      ; ident = fd
8051fc11  49 63 8e b4 00 00 00  movsxd rcx,[r14+0xb4] ; fdp->fd_nfiles
8051fc18  48 39 c8           cmp rax,rcx
8051fc21  49 03 86 b8 00 00 00  add rax,[r14+0xb8]   ; fdp->fd_knlist
8051fc28  ...                link knote into fd_knlist[fd]
```

so the core also has a per-fd list from which close/`kqueue_close` drops
knotes. The `cdevpriv` is per-file, not per-unit: a second `open()` creates a
different context, and `dup()` shares the same file (and therefore the same
reference count), not a second one. There is no cross-fd object to free.

### 3.4 `pass` and the static-softc rows

`pass` is the only one whose close frees a list that f_event inspects, but the
inspection is a flag test, not a dereference:

```
pass f_event 0xffffffff80d70b10:
  rax = [rdi+0x70]          ; softc
  rcx = [rax+0x28]          ; ifnet-ish object
  cmp qword [rcx+0x5d0],0
  setne al
```

`pass_close` frees list nodes rooted at `[obj+0x5d0]/[+0x5a0]/[+0x5b0]`
(`0x80d6f6ba`, `0x80d6f75a` call `uma_zfree 0x80644ab0`), but f_event never
loads through `[obj+0x5d0]`; it only tests the head pointer. Even if `pass`
were reachable it would be a stale-flag, not a read primitive. It is absent
from the jail devfs (`probe214`).

---

## 4. PROVEN vs INFERRED

**PROVEN [C]**

* 28 `d_kqfilter` entries; the real kqfilter/f_event/close targets and the
  exact `kn+0x68`/`kn+0x70` stores in the table above.
* `zlib`, `mp4_*`, `pass`, `tty`, `deci5_*` use `[cdev+0xa8]` static per-unit
  softcs; their closes contain no free of that softc.
* `hmd2_reloc/track/leddet/image/gen_data/slam_trace`, `luke`, `auditpipe`,
  `bt`, `usbdev` use `devfs_get_cdevpriv` for `kn_hook`; their opens call
  `devfs_set_cdevpriv`; `0x806a47c0` is the destructor that frees the context.
* `kqueue_register` stores an owned `struct file *` at `kn+0x60` and the error
  path decrements `f_count`/`fdrop`s it; `kn_fop` is stored at `kn+0x68`.
* `knote_link` links isfd knotes into `fdp->fd_knlist[ident]` using
  `[fdp+0xb4]` (nfiles) and `[fdp+0xb8]` (array).
* `deci5_tty_in` WRITE `kn_hook` is a per-pid BSS slot; close sets pid=-1,
  destroys `slot+0x40`, zeroes `slot+0x50..+0x78`, and does not touch `slot+8`.
* `0xffffffff80a27500` is a plain `mov eax,[rdi]; ret` u32 load.
* `devctl` kqfilter never writes `kn+0x70`; `hmd2_cmd`, `log`, `ctrlp`,
  `mbus`, `mbus_av`, `pltauth*`, `hmd_cmd`, `deci5_tty_out` either write only
  `kn+0x68` or never read `kn+0x70` in f_event.

**INFERRED [H]**

* The exact order of `knote_fdclose` vs `fdrop`/`d_close` in `kern_close`.
  It does not affect the conclusion: the knote's own `f_count` reference
  alone prevents `d_close`/the cdevpriv dtor while the knote lives. (If the
  core also detaches first, that is an additional layer, not a requirement.)
* That no user-triggerable device-destroy/revoke path exists for the 0666
  cdevpriv nodes. `devfs_destroy_cdevpriv` is reached from the device destroy
  path (`0xffffffff808eae00` -> `0x808eb1a0` -> `0x806a47c0`), but no
  WebContent-reachable ioctl/close was found that calls it while a knote
  survives. This is the one place a hardware test could still surprise us.

**Not claimed**

* No claim that `deci5_tty_in` is a read/write primitive. It is a
  reachable shared-slot invalidation; the deref is fixed and the post-close
  slot is static.
* No claim that the `hmd2` family is "global only". The prior T4 sentence is
  corrected here.

---

## 5. Oracle / blocker / next surface

### 5.1 The blocker, in one sentence per family

* **Static-softc family** (`zlib`, `deci5_tty_out`, `deci5_tty_in` READ,
  `mp4_dump_*`, `pass`, `tty`, `hmd_cmd`, `mbus*`, `devctl`, `log`, `ctrlp`,
  `pltauth*`): `d_close` never frees the object at `kn+0x70`; the object is
  BSS or a global, so there is no free to race.
* **Per-open `cdevpriv` family** (`luke`, `auditpipe`, `bt`, `usbdev`,
  `hmd2_reloc/track/leddet/image/gen_data/slam_trace`): the object *is* freed
  (by `devfs_destroy_cdevpriv`), but only when the `struct file` is destroyed,
  and the knote owns a file reference; there is no second fd that shares the
  same `cdevpriv`.
* **`deci5_tty_in` WRITE**: the only shared object a close invalidates, but
  close does not free it and f_event reads fixed `[slot+8]`, never an
  attacker offset.

### 5.2 Safe oracle for the closest surface (`deci_stdin` EVFILT_WRITE)

This is a **diagnostic**, not an exploit. It answers whether the per-pid slot
is actually torn down underneath a surviving knote and whether the reference
stays valid.

```c
/* WebContent, uid 1.  Do NOT open O_WRONLY: write-open needs cap62. */
int a = open("/dev/deci_stdin", O_RDONLY);
int b = open("/dev/deci_stdin", O_RDONLY);   /* same pid -> same slot     */
int kq = kqueue();
struct kevent ev = { .ident=a, .filter=EVFILT_WRITE, .flags=EV_ADD|EV_CLEAR };
kevent(kq, &ev, 1, NULL, 0, NULL);           /* arms kn_hook = pid slot   */
close(b);                                    /* any fd of pid clears slot */
struct timespec ts = { .tv_sec=1 };
struct kevent out;
int n = kevent(kq, &ev, 1, &out, 1, &ts);    /* re-arm + f_event          */
```

Static prediction:

* `a`'s knote is still live (the file reference), so `f_event` runs.
* The slot is logically free (`pid=-1`), `slot+0x40` callout drained,
  `slot+0x50` knlist zeroed, but `slot+8` still points at the per-pid
  queue object.
* `f_event` therefore returns `(*(u32*)queue != 0)` and writes that value to
  `kn_data`; no panic, no leak of an attacker-chosen address.

Outcomes and interpretation:

1. `kevent` returns 1 with `out.data` 0/1 and the process lives: the slot is
   static and stale; **no primitive**, retire this line.
2. `kevent` returns -1 / the process dies in `0xffffffff808a20a0` (lock or
   `[slot+8]`): close/teardown actually freed or poisoned the slot; the
   surface is **DoS-only** unless a later `open`/`write` can repoint `slot+8`
   (write is cap62-gated, so it cannot from WebContent).
3. `kevent` returns `EBADF`/`EINVAL` at arm time: EVFILT_WRITE is not armable
   on an `O_RDONLY` deci fd; the surface is unreachable and the line closes.

If outcome 3 or 1 occurs, **stop**: the `d_kqfilter` lane is statically and
empirically closed. Do not escalate to a write/panic variant.

### 5.3 Single next surface

**`deci5_tty_in` EVFILT_WRITE per-pid slot** — specifically the question
"can `slot+8` be repointed after a close + slot reuse while a first-fd knote
survives?" Static answer: **no** — close does not free or rewrite `slot+8`,
and the reuse path writes only `+0/+0x10/+0x38` and the `+0x40..+0x90`
region. It is the only WebContent-reachable `kn_hook` that a close
invalidates, so the oracle above is still the cheapest end-to-end check.

If that oracle shows a static/stale slot (expected), the next program surface
is **not** another cdev `d_kqfilter`; it is the already-staged
notification/EVFILT-15 work (`probe521` / `/dev/notification` unit sweep) and
the queued-task lane in `research/subagent_evfilt_single_kevent.md`.

---

## 6. Reproduction / tooling

* Raw scan: write the three `PT_LOAD` tuples, scan the writable segment for
  `u32 0x17122009`, read `+0x08` name / `+0x10/+0x20/+0x28/+0x30/+0x38/+0x60`
  slots, and resolve `jmp rel32` with capstone.
* Disassembly helper used here: `/tmp/opencode/dkq/kdis.py` (capstone, same
  base mapping as `research/dis14.py`). It is transient; no repo file was
  changed.
* Knote/fops layout and the EVFILT-15 drop path:
  `research/subagent_evfilt_single_kevent.md` §2 (addresses `0x8051c940`,
  `0x8051fbc0`, `0x8051a97d`).
* zlib DMA/lifetime: `research/subagent_zlib_dma_lifetime.md` §4/§7 (close
  waits for `inflight`, unwires, never frees the softc).
* Jail reachability: `research/subagent_device_gates.md` §2 (probe214 listing)
  and §3 (open gates); `host.log:41908` for the literal dirent list.
