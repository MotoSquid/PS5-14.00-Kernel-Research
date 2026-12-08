# Sony 0666 character-device `d_ioctl` audit — PS5 14.00 (WebContent jail)

**Date:** 2026-12-06
**Target:** retail 14.00 kernel `dump/kernel_1400/kernel_1400.elf`
(text base `0xffffffff80210000`; VA→file = `VA − 0xffffffff80200000`;
the 3 LOADs are `0xffffffff80210000/0xce0000` @ `0x10000`,
`0xffffffff80ef0000/0xda5000` @ `0xcf0000`,
`0xffffffff81c95000/0x12dcc28` @ `0x1a95000`).
**Caller model:** WebContent sandbox, uid 1, `is_in_sandbox=1`, no cred bits.
**Scope:** static only. No hardware, no commits, no uploads, no existing file changed.
**Confidence:** **[C]** instruction-level in this image; **[X]** confirmed on
hardware in an earlier probe (cited, not re-run); **[H]** inference.

---

## 0. Verdict

**No deterministic kernel memory-safety bug was found in the `d_ioctl`
handlers of the Sony nodes WebContent can open.**

The surface decomposes as:

* `camera` (`luke`, 0666): a large in-function command switch, but every
  `copyin`/`copyout`/`memcpy` length is a compile-time constant except one
  control-transfer length, and that one is bounded by `data[4] < 0xf`
  at `0xffffffff80cd5c85`. The bound is applied to the only path that reaches
  the variable `memcpy` at `0xffffffff80cd5e6f` (§3.1). This is the nearest
  miss; removing the check would make it a kernel stack overflow.
* `sce_zlib` (0666): three commands. `0xc0185a03` validates a user range
  against the caller's `vmspace`; `0xc0305a01` re-validates and holds DMEM
  pages; `0xc0305a02` is a TAILQ *search by handle*, not an index. No
  user-controlled index, no length copy. The only residual is the known
  `open`/`close` unit-reinitialisation race, which is a hang/panic and also
  requires the DMEM-object gate (already closed in
  `research/subagent_zlib_dma_lifetime.md`).
* `hmd2_cmd/imu/track/leddet/image/gen_data/slam_trace/gaze` (0666): all
  user pointers end in `copyin`/`copyout` (`0xffffffff80b9ee40` /
  `0xffffffff80b9ee90` / `0xffffffff80e06xxx`) with the `< 2^47` check.
  Every kernel destination is a fixed local; the one 0x108-byte `memcpy`
  (`0xffffffff808db63d`) is reached only by the command whose `_IOC` size is
  exactly `0x108` (`0x8108bc32`).
* `deci5_tty_out` / `deci5_tty_in`: `d_ioctl` is **NULL** (`+0x38 == 0`) for
  both cdevsws, and `/dev/deci_stdin`/`/dev/deci_stdout` use the same two
  cdevsws. There is no deci ioctl surface at all.
* `mp4_dump_for_syscore/decid`, `ctrlp`, `pass`, `log`: **absent from the
  jail devfs** (`research/subagent_device_gates.md` §2; hardware probe214).
  Their ioctls are out of scope by reachability.

The closest *bug-shaped* code is the camera control-transfer path; the exact
bound and the safe oracle are in §3.1 and §6.

---

## 1. Node / cdevsw / method map

`d_version` is the low dword of `cdevsw+0x00`; all entries below read
`0x17122009` with `d_flags == 0` in the high dword. Layout used here
(FreeBSD-11 style): `+0x08 d_name`, `+0x10 d_open`, `+0x18 d_fdopen`,
`+0x20 d_close`, `+0x28 d_read`, `+0x30 d_write`, `+0x38 d_ioctl`,
`+0x40 d_poll`, `+0x48 d_mmap`, `+0x60 d_kqfilter`.

| node | mode | cdevsw | d_open | d_close | d_ioctl | d_mmap | jail |
|---|---:|---|---|---|---|---|---|
| `camera` (`luke`) | 0666 | `0xffffffff82ac92a0` | `0xffffffff80cd41a0` | `0xffffffff80cd4240` | **`0xffffffff80cd4960`** | `0xffffffff80cd6c80` | present [X] |
| `sce_zlib` | 0666 | `0xffffffff82786c70` | `0xffffffff80a98540` | `0xffffffff80a98700` | **`0xffffffff80a98970`** | — | present [X] |
| `sce_zlib_sys` | 0600 | `0xffffffff82786c70` | `0xffffffff80a981b6` | same | same | — | absent |
| `hmd2_cmd` | 0666 | `0xffffffff82438168` | `0xffffffff808db150` | `0xffffffff808db160` | **`0xffffffff808db180`** | `0xffffffff808dbd00` | present [X] |
| `hmd2_imu` | 0666 | `0xffffffff82438228` | `0xffffffff808dbdd0` | `0xffffffff808dbde0` | **`0xffffffff808dbe00`** | — | present [X] |
| `hmd2_log` | 0666 | `0xffffffff824383a8` | `0xffffffff808dc210` | `0xffffffff808dc220` | **NULL** | — | present [X] |
| `hmd2_reloc` | 0666 | `0xffffffff82438468` | `0xffffffff808dc230` | `0xffffffff808dc240` | **`0xffffffff808dc280`** | — | present [X] |
| `hmd2_track` | 0666 | `0xffffffff82438528` | `0xffffffff808dc340` | `0xffffffff808dc350` | **`0xffffffff808dc390`** | — | present [X] |
| `hmd2_leddet` | 0666 | `0xffffffff824385e8` | `0xffffffff808dc4a0` | `0xffffffff808dc4b0` | **`0xffffffff808dc4f0`** | — | present [X] |
| `hmd2_image` | 0666 | `0xffffffff824386a8` | `0xffffffff808dc620` | `0xffffffff808dc630` | **`0xffffffff808dc670`** | — | present [X] |
| `hmd2_gen_data` | 0666 | `0xffffffff82438768` | `0xffffffff808dc760` | `0xffffffff808dc770` | **`0xffffffff808dc7c0`** | — | present [X] |
| `hmd2_slam_trace` | 0666 | `0xffffffff82438828` | `0xffffffff808dc880` | `0xffffffff808dc890` | **`0xffffffff808dc8e0`** | — | present [X] |
| `hmd2_gaze` | 0666 | `0xffffffff824388e8` | `0xffffffff808dc960` | `0xffffffff808dc970` | **`0xffffffff808dc9b0`** | — | present [X] |
| `deci5_tty_out` | 0666 | `0xffffffff82434408` | `0xffffffff8089a8a0` | `0xffffffff8089ab70` | **NULL** | — | `deci_*` present |
| `deci5_tty_in` | 0666 | `0xffffffff82434ed0` | `0xffffffff808a1660` | `0xffffffff808a1970` | **NULL** | — | `deci_stdin` present |
| `mp4_dump_for_decid` | 0666 | `0xffffffff82e3e9c8` | `0xffffffff80e5ba30` | `0xffffffff80e5bb00` | `0xffffffff80e5bbc0` | — | **absent** |
| `mp4_dump_for_syscore` | 0666 | `0xffffffff82e3e8e0` | `0xffffffff80e5b4a0` | `0xffffffff80e5b530` | `0xffffffff80e5b5c0` | — | **absent** |
| `pass` | 0666 | `0xffffffff82b151a8` | `0xffffffff80d6f4a0` | `0xffffffff80d6f5c0` | `0xffffffff80d6f9f0` | — | **absent** |
| `log` | 0666 | `0xffffffff82e3cdc8` | `0xffffffff80e35680` | `0xffffffff80e35770` | `0xffffffff80e35950` | — | **absent** |
| `ctrlp` | 0666 | `0xffffffff82e49780` | `0xffffffff80ed6b30` | `0xffffffff80ed6b50` | `0xffffffff80ed6c70` | — | **absent** |

The `deci5_tty_out` cdevsw is the one whose `make_dev` site is
`0xffffffff8089a7cf` (mode `0x1b6`, fmt `"%s"`, arg `"deci_stdout"` at
`0xffffffff815733aa`); `deci5_tty_in` is created at `0xffffffff808a159f`
with `"deci_stdin"` (`0xffffffff815bd84a`). Both have `+0x38 == 0`
(verified by reading the cdevsw qword; no thunk exists).

Two other `hmd2` cdevsws exist but are not in the jail listing:
`hmd2_dfu` (`0xffffffff824382e8`, ioctl `0xffffffff808dc170`, size-0
commands only) and the `hmd2_log` stub above (ioctl NULL).

---

## 2. Command tables

`_IOC` decode: `dir = cmd >> 30`, `size = (cmd >> 16) & 0x1fff`,
`group = (cmd >> 8) & 0xff`, `num = cmd & 0xff`.
`0xc0…` = READ|WRITE, `0x80…` = READ, `0x40…` = WRITE, `0x20…` = VOID/size 0.

### 2.1 `camera` — `0xffffffff80cd4960` (group `0x8e`)

The dispatcher is a two-level switch:

* explicit compares for `0xc0108e14`, `0xc0048e26`, `0xc0208e18`,
  `0xc0148e1d`, `0xc0108e15`, `0xc0108e1f`, `0xc0108e26`, `0xc0388e1b`,
  `0xc0208e19`, `0xc0308e14`, `0xc0048e23`, `0xc0388e1c`, `0xc0388e1d`,
  `0xc0048e27`, `0xc00c8e2d`, `0xc0148e1e`, `0xc0148e2b`, `0x40308e24`,
  `0x40408e22`, and the pair `0xc0468e02/0xc0468e03`;
* table **A** at `0xffffffff81b12c98` for `cmd − 0xc0088e08 <= 0x26`
  (verified base from `lea rcx,[rip+0xe3e225]` at `0xffffffff80cd4a6c`);
  only these indices are non-default:
  `0xc0088e08`, `0xc0088e09`, `0xc0088e0a`, `0xc0088e17`, `0xc0088e20`,
  `0xc0088e21`, `0xc0088e28`, `0xc0088e29`, `0xc0088e2a`, `0xc0088e2e`
  → handlers `0x80cd4a7c`, `0x80cd5b93`, `0x80cd56c2`, `0x80cd5648`,
  `0x80cd56dc`, `0x80cd5848`, `0x80cd576d`, `0x80cd557a`, `0x80cd57bb`,
  `0x80cd57ee`;
* table **B** at `0xffffffff81b12d34` for `cmd − 0xc0188e16 <= 0x19`
  (base from `lea rcx,[rip+0xe3dfb2]` at `0xffffffff80cd4d7b`);
  non-default: `0xc0188e16` → `0x80cd4d8b`, `0xc0188e18` → `0x80cd594d`,
  `0xc0188e1a` → `0x80cd59d9`, `0xc0188e2f` → `0x80cd5a3b`.

Every case is in-function. The user-visible lengths are constants:
`0x2d8`, `0x208`, `0x180`, `0x8d8`, `0x74`, `0x70`, `0x68`, `0x2c`,
`0x18`, `0x10`, `0x8`, `0x4`, `0x0`. The only variable length taken directly
from the ioctl data is `data[4]` in the control-transfer path (§3.1), bounded
`< 0xf`. One other copy takes its length from a 3-entry table
(`0xffffffff81b12fe8`, indexed by `data[4] - 0x20` after `cmp eax,2` at
`0xffffffff80cd6032`), so it is one of three constants, not an arbitrary
length.

Notable commands:

| cmd | dir/size | handler | user fields | audit |
|---|---|---|---|---|
| `0xc0088e08` | RW 8 | `0x80cd4a7c` | `[data]` user ptr, copyin/out `0x2d8` | length fixed |
| `0xc0308e14` | RW 0x30 | `0x80cd5225` | `[0]`,`[4]`,`[8]`,`[0xc]`,`[0x14]`,`[0x20]`,`[0x28]`, `[0x18]` out | all offsets ≤ 0x30; safe |
| `0xc0108e15` | RW 0x10 | `0x80cd50d2` | `[0]`,`[4]` u32 → device op | no copy; safe |
| `0xc0108e1f` | RW 0x10 | `0x80cd5042` | `[4]`,`[8]` u32 → device op | no copy; safe |
| `0xc0108e26` | RW 0x10 | `0x80cd4b83` | `[data+8]` user ptr, copyin 0x10 | safe |
| `0xc0388e1b` | RW 0x38 | `0x80cd4bf4` | state machine, fixed | safe |
| `0xc0208e19` | RW 0x20 | `0x80cd5340` | `[data+0x10]` user ptr, copyin 0x18 | safe |
| `0xc0388e1c` | RW 0x38 | `0x80cd58ce` | `[8]` selector 1/2, `[0x20]` user ptr, copyin 0x74 | safe |
| `0xc0388e1d` | RW 0x38 | `0x80cd4e33` | `[8]` user ptr, copyin 0x208 into a 0x208 local | safe |
| `0xc0048e23` | RW 4 | `0x80cd4d21` | none (global state) | safe |
| `0xc0048e27` | RW 4 | `0x80cd589c` | `[0]` u32 → global | safe |
| `0xc00c8e2d` | RW 0xc | `0x80cd4fe2` | fixed 3×u32 out | safe |
| `0xc0148e1e` | RW 0x14 | `0x80cd5a60` | writes `[0]`,`[0xc]` | safe |
| `0xc0148e2b` | RW 0x14 | `0x80cd51c2` | fixed state | safe |
| `0x40308e24` | W 0x30 | `0x80cd4f7f` | `[0]` user ptr, copyin/out | safe |
| `0x40408e22` | W 0x40 | `0x80cd4f99` | `[0]=0`, capability test | safe |
| `0xc0468e02` | RW 0x46 | `0x80cd5136`/`0x80cd5df5` | `[0]` u16, `[2]` u16, `[4]` len, `[6..]` data | **len `data[4]` must be `< 0xf`; checked at `0x80cd5c85`** (§3.1) |
| `0xc0468e03` | RW 0x46 | same | same | same check; this one reaches the `memcpy` at `0x80cd5e6f` |

### 2.2 `sce_zlib` — `0xffffffff80a98970` (group `0x5a`)

| cmd | dir/size | handler | user fields | audit |
|---|---|---|---|---|
| `0xc0185a03` | RW 0x18 | in-function `0x80a98bbb` | `[0]` va, `[8]` u32 len | `len != 0`, `va != 0`, page-align, `start >= vm_min`, `end <= vm_max`; no copy, no index |
| `0xc0305a01` | RW 0x30 | `0x80a98af0` → `0x80a99340` + `0x80a99480` | src/dst va, lengths, flags | `[data+8] == 1` checked; `0x80a99480` re-validates and requires the DMEM-object marker; page hold until completion |
| `0xc0305a02` | RW 0x30 | `0x80a98a9a` | `[0]` handle | walks `softc->completed` (`+0x80`) comparing `[job+0x20]`; no array index, no copy length |

The job array is a static BSS slab (`0xffffffff83d5f0c0 + unit*0x7600`,
64 × `0x1d8`); submit pops from the free TAILQ (`0x80a99340`), reap unlinks
from the completed TAILQ. A second reap cannot find the same handle (it is no
longer on that list).

### 2.3 `hmd2_*` — groups `0xbc`/`0xbd`/`0xbe`/`0xbf`

| node | handler | commands (all `_IOC` sizes shown) | data access |
|---|---|---|---|
| `hmd2_cmd` | `0xffffffff808db180` | `0x2000bc14`, `0x2000bc2f`, `0x8001bc13`(1), `0x8001bc19/1a/1c`(1), `0x8004bc07/08`(4), `0x8008bc00`, `0x8009bc18`(9), `0x800abc11/12/29/33/34`, `0x800bbc16`, `0x800cbc03`, `0x8010bc04`, `0x8014bc11/29/2a`(0x14), `0x8015bc09/0a`, `0x8018bc01/02`, `0x8028bc27`(0x28), `0x8040bc1e/1f/20`(0x40), `0x8108bc32`(0x108) | byte/word/qword fields read only up to the encoded size; bulk path `0x8108bc32` is exactly 0x108 |
| `hmd2_imu` | `0xffffffff808dbe00` | `0x2000bc66/67`, `0x8004bc68/69/6d/6e`, `0x8008bc65/67/68/6c/6d`, `0x8010bc6b/6c`, `0x8020bc6a/6f` | `[0]`,`[4]`,`[8]`,`[0x10]`,`[0x18]` → copyout helpers |
| `hmd2_reloc` | `0xffffffff808dc280` | `0x2000bdf6/7`, `0x8008bdf5`(8) | `[0]` user ptr → copyout 0x10 |
| `hmd2_track` | `0xffffffff808dc390` | `0x2000bccb/cc`, `0x8008bcc8/9`(8), `0x8010bcca`(0x10) | `[0]`,`[8]` → copyout |
| `hmd2_leddet` | `0xffffffff808dc4f0` | `0x2000bd2e/2f`, `0x8008bd2d`(8), `0x8010bd30/31/32`(0x10), `0x8018bd30`(0x18) | `[0]` ptr copyout; `data` copied 0x18 into ctx+0x5c |
| `hmd2_image` | `0xffffffff808dc670` | `0x2000bf85/86`, `0x8010bf86/87`(0x10), `0x8018bf88`(0x18) | `[0]` dest ptr + `[8]` selector; copyout fixed 0x118 |
| `hmd2_gen_data` | `0xffffffff808dc7c0` | `0x2000be5a/5b`, `0x8028be59`(0x28) | `[0]` index ≤ 0x12, `[0x20]` value; table at `0xffffffff81b14450` |
| `hmd2_slam_trace` | `0xffffffff808dc8e0` | `0x2000bf21/22` | no data deref |
| `hmd2_gaze` | `0xffffffff808dc9b0` | `0x8001bd95`(1), `0x8008bd92`(8), `0x8010bd93/94`(0x10), `0x8020bd93`(0x20) | `[0]`..`[0x18]` → copyout helpers |

All downstream helpers taking a pointer from the ioctl buffer resolve to:
`0xffffffff80b9ee40` = `copyin` (calls `0xffffffff80460eb0`),
`0xffffffff80b9ee90` = `copyout` (calls `0xffffffff80460e00`),
`0xffffffff80e06ee0` / `0xffffffff80e06d10` / `0xffffffff80e0a2a0` / etc. =
stack locals + `copyout`. No helper treats `[data]` as a kernel VA.

Several `hmd2_cmd` branches call `0xffffffff80810f20` (cap bit 62) and are
therefore not WebContent-reachable; the commands without that check are the
ones audited above. `hmd2_image`/`gen_data`/`leddet`/`track`/`reloc` do not
check cap-62 on their `d_ioctl` entry (only the per-open context exists).

### 2.4 `deci5_tty_*`

No `d_ioctl`. `ioctl()` from WebContent on `/dev/deci_stdin`,
`/dev/deci_stdout`, and the `deci_tty2..14,a0,b0,c0` nodes reaches the
generic `ENOTTY` path. There is no command switch to audit.

### 2.5 absent nodes

`mp4_dump_for_syscore/decid`, `ctrlp`, `pass`, `log` are not in the jail
devfs listing (`subagent_device_gates.md` §2, probe214). Their cdevsws and
ioctls exist in the image but are unreachable; `subagent_a53_kernel_lead.md`
§7 already records the authid gates for the mp4 pair.

---

## 3. Instruction evidence

### 3.1 `camera` control-transfer length — the nearest miss

Command pair `0xc0468e02` / `0xc0468e03` enters at `0xffffffff80cd5136`
(the `jb 0x80cd5136` after `cmp rax,2` at `0xffffffff80cd4e0d`):

```
80cd5148  mov rcx, [rbp-0xaa0]        ; softc
80cd5154  cmp dword [rcx+0x1b0], 1
80cd515b  jne 0x80cd5c85              ; only if not initialised
...
80cd5c85  cmp byte ptr [r12+4], 0xf   ; r12 = ioctl data; data[4] = len
80cd5c8b  jb  0x80cd5df5              ; len < 15 -> continue
80cd5c91  ... error path, r15d = 0x802e0000
...
80cd5df5  mov eax, 0xc0468e02
80cd5dfa  cmp r13, rax
80cd5dfd  jne 0x80cd5e53              ; 0xc0468e03 falls here
80cd5dff  mov dword [rcx+0x1b4], 1
80cd5e09  jmp 0x80cd5e7b
80cd5e53  mov dword [rcx+0x1b4], 0
80cd5e5d  lea rdi, [rcx+0x1b8]        ; softc buffer
80cd5e64  lea rsi, [r12+6]            ; data+6
80cd5e69  movzx edx, byte [r12+4]      ; len < 0xf
80cd5e6f  call 0xffffffff80460ce0      ; memcpy(softc+0x1b8, data+6, len)
```

The reverse direction is reached only after `ctrl_xfer` returns a
non-`-1`/`4`/`0x23` status (`0xffffffff80cd5ef4..0x80cd5f01`) and uses the
saved `softc[0x1a4]`:

```
80cd610f  mov rsi, [rbp-0xaa0]
80cd6116  movsxd rdx, dword [rsi+0x1a4]  ; saved data[4], still < 0xf
80cd6126  cmp dword [rsi+0x1b4], 0
80cd6130  test ebx, ebx                  ; status >= 0
80cd614f  call 0xffffffff80460ce0        ; memcpy(data+6, softc+0x1b8, len)
```

Because the only entry to `0x80cd5df5` is the `jb` at `0x80cd5c8b`, both the
write into softc and the copy back into `data+6` are bounded by `0xe`. The
ioctl buffer is 0x46 bytes (and the generic wrapper gives 0x80 bytes of
scratch), so `6 + 0xe = 0x14` is well inside. **This is the exact check that
closes the camera surface.**

### 3.2 `sce_zlib` reap — list search, not index

```
80a98aa8  mov r12, [r14+0x80]          ; softc->completed head
80a98ab4  mov rax, [r13]               ; user handle
80a98ac0  cmp qword [r12+0x20], rax
80a98ac5  je  0x80a98c28               ; unlink this job
80a98acb  mov r12, [r12+0x1c8]         ; next
```

No scaling by the handle, no `handle & 0x3f`; an arbitrary 64-bit handle
only walks the list and returns `EINVAL` (`0x16`) if not found.

### 3.3 `sce_zlib` validate — range check rejects kernel VAs

```
80a98bbb  mov rdx, [rbp-0x48]          ; data
80a98bcb  mov ecx, [rdx+8]             ; u32 len
80a98bd7  mov rbx, [rdx]               ; va
80a98be3  lea r13, [rcx+rbx+0x3fff]
80a98bf4  and rbx, ~0x3fff
80a98bfb  and r13, ~0x3fff
80a98c02  cmp rbx, r13
80a98c05  ja  0x80a98c1e              ; wrap -> EACCES
80a98c12  cmp rbx, [vmspace+0x20]      ; vm_min
80a98c18  cmp r13, [vmspace+0x28]      ; vm_max
```

A kernel VA (`>= 2^47`) fails the `vm_max` compare before any page lookup.

### 3.4 `hmd2_cmd` 0x108 bulk path — size matches

```
808db614  mov ecx, 0x8108bc32
808db619  cmp r15, rcx
808db61c  jne 0x808dbccc
808db62b  lea r15, [rbp-0x130]
808db632  mov edx, 0x108
808db637  mov rsi, r14                 ; ioctl buffer (malloc(0x108))
808db63d  call 0xffffffff80460ce0      ; memcpy(local, data, 0x108)
808db642  sub rsp, 0x110
808db649  mov ecx, 0x21
808db64e  mov rdi, rsp
808db651  mov rsi, r15
808db654  rep movsq                    ; 0x21*8 = 0x108
```

`0x8108bc32` decodes to size `0x108`, so the source is exactly `0x108`;
the destination local spans `[rbp-0x130, rbp-0x28)`, ending at the canary at
`[rbp-0x28]` (saved at `0xffffffff808db1a6`). No overflow.

### 3.5 `hmd2_image` 0x8018bf88 — pointer + selector, fixed copyout

```
80cd6ee  mov rsi, [r15]        ; user destination pointer
80cd6f1  mov edx, [r15+8]      ; selector, not length
80cd6f8  call 0xffffffff809b0d90
...
809b0e15 test r14d, r14d       ; selector
809b0f48 mov edx, 0x118
809b0f57 call 0xffffffff80b9ee90  ; copyout(dst, local, 0x118)
```

The selector chooses the cached vs pending queue; the copy length is the
constant `0x118`.

### 3.6 `deci5_tty_out/in` — no ioctl

`cdevsw+0x38` is `0` for both `0xffffffff82434408` and `0xffffffff82434ed0`
(checked by reading the qword; the nearby `+0x60` kqfilter thunks exist, so
the layout is right). `ioctl()` on these nodes cannot reach a driver handler.

---

## 4. Per-device closure (exact checks)

| device | exact check that closes it |
|---|---|
| `camera` | `cmp byte [data+4],0xf; jb` at `0xffffffff80cd5c85` guards the only variable `memcpy`/copy-back (`0xffffffff80cd5e6f`, `0xffffffff80cd614f`). All other copy lengths are immediate constants. |
| `sce_zlib` | `0xc0185a03` `vm_min/vm_max` range check at `0xffffffff80a98c12..18`; `0xc0305a01` re-checks in `0xffffffff80a99480`; `0xc0305a02` TAILQ search at `0xffffffff80a98ac0` (no index). |
| `hmd2_cmd` | `0x8108bc32` memcpy length `0x108` == `_IOC` size; every other branch reads ≤ encoded size; all user pointers → `copyin`/`copyout`. |
| `hmd2_imu` | `0x2000bc66/67` ignore `data`; the rest read `[0]`/`[4]`/`[8]`/`[0x10]`/`[0x18]` into `copyout` helpers. |
| `hmd2_reloc` | `0x2000bdf6/7` ignore `data`; `0x8008bdf5` passes `[0]` to a `copyout`-only helper (`0xffffffff8080e360`, `0xffffffff80b9ee90`). |
| `hmd2_track` | `0x2000bccb/cc` ignore `data`; `0x8008bcc8/9`/`0x8010bcca` → `copyout`. |
| `hmd2_leddet` | `0x2000bd2e/2f` ignore `data`; `0x8018bd30` copies exactly `0x18` into a context field; others → `copyout`. |
| `hmd2_image` | `0x8018bf88` selector + fixed `0x118` copyout; `0x8010bf86/87` fixed fields. |
| `hmd2_gen_data` | `0x80cf81d5` `cmp rcx,0x12` bounds the table index; `[data+0x20]` compare uses a per-index table at `0xffffffff81b14450`. |
| `hmd2_slam_trace` | only `0x2000bf21/22`, both size 0, no `data` deref. |
| `hmd2_gaze` | `0x8001bd95` reads one byte; `0x8008bd92`/`0x8010bd93/94`/`0x8020bd93` → `copyout`. |
| `deci5_tty_out/in` | `d_ioctl == NULL`. |
| `mp4_dump_*`, `ctrlp`, `pass`, `log` | absent from jail devfs. |

---

## 5. Nearest misses, and why they are not bugs

1. **Camera control transfer (`0xc0468e02/03`).** If the `< 0xf` check at
   `0xffffffff80cd5c85` were absent, `data[4]` (0..255) would drive both
   `memcpy(softc+0x1b8, data+6, len)` and `memcpy(data+6, softc+0x1b8, len)`
   against a 0x46-byte ioctl buffer / 0x80-byte stack scratch — a kernel stack
   overflow and a stack read. The check is present on the only entry path.
   Verified control flow: `0x80cd4e0d` (`cmp rax,2`) → `0x80cd5136` →
   `0x80cd5154` → `0x80cd5c85` (`jb`) → `0x80cd5df5`.
2. **`hmd2_cmd` 0x8108bc32.** `memcpy` of `0x108` into `[rbp-0x130]` looks
   like a 0x108-into-0x100 overflow until the frame is measured:
   `sub rsp,0x110`, buffer ends at `[rbp-0x28]`, which is exactly the canary
   slot (not overwritten). The `_IOC` size is `0x108`.
3. **`hmd2_image` `[data+8]`.** Looks like a user length next to a user
   pointer; disassembly shows it is a 0/1 selector (`test r14d,r14d` at
   `0xffffffff809b0e15`), and the copy length is `0x118`.
4. **`sce_zlib` handle.** Looks like an index; it is a TAILQ key
   (`cmp [job+0x20], handle`), not `base + handle*stride`.
5. **`sce_zlib` open/close race.** `close()` clears the unit-init flag and a
   second `open()` re-zeroes the 64-slot job slab (`0xffffffff80a985b1`).
   This is a deterministic *zeroing of a live job* (hang/panic), but it
   requires two fds plus a third thread and the DMEM-object gate; it is not a
   single-ioctl write primitive. Already recorded in
   `research/subagent_zlib_dma_lifetime.md` §7.
6. **Camera async USB worker.** The ioctl hands fixed-size kernel buffers to
   `0xffffffff804e2a40/2c70/3ec0/4a80/0a80` (`luke` camera ops). Whether one
   of those retains a pointer past the ioctl is a worker-lifetime question,
   not a missing bound in `d_ioctl`; the `d_mmap`/DMA lifetime audits
   (`subagent_dev_mmap_phys.md`) cover the buffer side. No instruction-level
   missing check was found in this pass.

---

## 6. Best primitive / safe oracle

**Best primitive: none.** There is no OOB write/read, UAF, type confusion or
arbitrary free reachable from these ioctls in a single call.

Safe, non-destructive oracles that confirm the closures:

1. **Camera bound oracle (safe even if the code were buggy at larger
   lengths).** `open("/dev/camera", O_RDWR)` then
   `ioctl(fd, 0xc0468e03, buf)` where `buf` is a mapped 0x46-byte page with
   `buf[4] = 0xe` (allowed) and then `buf[4] = 0xf` (must be rejected).
   Expected: `0xe` reaches the control-transfer path (return depends on the
   camera), `0xf` returns the driver error `0x802e0000` without touching
   `buf+6`. A return of `0` for `0xf` would mean the bound moved; do not go
   above `0xf` until that is explained. Both values are small enough that
   even a missing check writes only 15 bytes at `data+6` (inside the 0x80
   scratch), so the probe itself is safe.
2. **zlib reap oracle (read-only).** `ioctl(fd, 0xc0305a02, &zero32)` with
   handle 0 returns `-EINVAL` (`0x16`) and never dereferences a job; this is
   the probe already used by `subagent_devices.md` §3.1(c).
3. **hmd2 dispatch oracle (read-only copyout).**
   `ioctl(fd, 0x8008bc65, &in)` on `/dev/hmd2_imu`, where `in` is a
   `{u64 ptr}` pointing at a 0x34-byte user buffer, copies 0x34 bytes from a
   stack local to that buffer and returns 0; it proves the non-cap command
   path without any kernel write.

If a future diff removes `0xffffffff80cd5c85`, the camera pair becomes a
kernel stack overflow; that is the one instruction to watch.

---

## 7. Cross-check with existing closures (not re-reported)

* `/dev/sce_zlib` DMA/page lifetime and the `open`/`close` reinit race:
  `research/subagent_zlib_dma_lifetime.md` §0, §2, §6, §7. This pass only
  re-checked the three ioctl command bodies; no new defect.
* `/dev/hmd2_cmd` `d_mmap` and the fixed HMD pages: `subagent_dev_mmap_phys.md`
  §2/§4 and `subagent_devices.md` §4; not re-reported.
* `hmd2_*` kqfilter / per-open `cdevpriv` / `d_close` lifetimes:
  `subagent_dkqfilter_kn_hook.md` rows 8–13, 18, 20; the knote holds a file
  reference, `d_close` does not free the cdevpriv, the dtor frees at fdrop.
  No ioctl frees the per-open context.
* `/dev/dce` un-gated copyin/copyout surface: `subagent_device_gates.md` §4.2.
* `blockpool`, `d_mmap`, CVE-2026-49418: unchanged; this surface does not
  touch them.
* The generic ioctl wrapper (0x80-byte stack scratch, `malloc(size)` for
  `size >= 0x81`, raw user argument for `IOC_VOID`) is the one documented in
  `subagent_device_gates.md` §4.0; the camera control-transfer command is the
  only place in this scope that would be sensitive to it, and it is bounded.

---

## 8. Method / artifacts

* Enumerated every `cdevsw` with `d_version == 0x17122009` in the RW segment
  and resolved `+0x08 d_name`, `+0x10 d_open`, `+0x20 d_close`, `+0x38
  d_ioctl`, `+0x48 d_mmap`, `+0x60 d_kqfilter` through the `jmp rel32` thunks.
* Decoded each `d_ioctl` with capstone 5 (`research/kd.py`,
  `research/dis14.py`) from `0xffffffff80210000`; jump tables resolved by
  reading the `lea rcx,[rip+disp]` base and the signed 32-bit entries.
* Reachability taken from `research/subagent_device_gates.md` §2/§3
  (probe214 jail listing) and `research/subagent_devices.md` §2.
* Cross-checked every user-pointer path against `0xffffffff80b9ee40`
  (`copyin` → `0xffffffff80460eb0`) and `0xffffffff80b9ee90`
  (`copyout` → `0xffffffff80460e00`), both with the `< 2^47` check.
* No hardware was touched; no existing file was modified; only this file was
  written.
