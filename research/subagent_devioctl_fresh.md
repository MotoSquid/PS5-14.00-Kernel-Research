# Fresh device-ioctl audit — PS5 retail 14.00 WebContent (uid 1, jailed)

**Status:** read-only static subagent report, 2026-12-06. No hardware was touched,
no file outside this report was created, and nothing was committed, pushed or
uploaded. Scratch scripts used during the pass were removed.

**Target:** `dump/kernel_1400/kernel_1400.elf` (retail 14.00, build root
`J03984597`). Text base `0xffffffff80210000`; `VA→file = VA − 0xffffffff80200000`
for the first LOAD (`0xffffffff80210000 @ +0x10000`), RO LOAD
`0xffffffff80ef0000 @ +0xcf0000`, RW LOAD `0xffffffff81c95000 @ +0x1a95000`.
cdevsw layout used: `+0x00 d_version`, `+0x08 d_name`, `+0x10 d_open`,
`+0x18 d_fdopen`, `+0x20 d_close`, `+0x28 d_read`, `+0x30 d_write`,
`+0x38 d_ioctl`, `+0x40 d_poll`, `+0x48 d_mmap`, `+0x60 d_kqfilter`.
`d_version == 0x17122009`, all `d_*` slots are CFI `e9 rel32` thunks.

**Reachability ground truth:** jail `/dev` dirents from `probe214`
(`host.log:41908`), i.e. the nodes WebContent can actually see:
`random urandom dipsw fd stdin stdout stderr deci_* null zero hmd2_cmd
hmd2_imu hmd2_track hmd2_leddet hmd2_image hmd2_gen_data hmd2_slam_trace
hmd2_gaze ctty hmd_cmd hmd_snsr hmd_3da hmd_dist sce_zlib bt hid mp3
dmem0 dmem1 dmem2 gc ajmi ajm dce rng dbggc sbl_srv encdec uvd_dec uvd_enc
fttrm duid acm gic notification0/1/6/7 usbctl camera a53mm a53mmsys
usb/ ugen0.1 ugen1.1 ugen2.1 ugen0.2`.

Confidence tags: **[P]** = proven at instruction level in this image;
**[X]** = confirmed on hardware in an earlier probe (cited, not re-run);
**[I]** = inference; **[H]** = hypothesis, not a finding.

---

## 0. Verdict

**No NEW reachable kernel memory-safety bug was found in the device
`d_ioctl` / `d_read` / `d_write` surface that a sandboxed uid-1 WebContent can
open.**

There is exactly one known device memory-corruption bug in this image — the
`/dev/mp3` `0xc010b402` size-mask/copyin mismatch (`0x80c26c00`) — but it is
**not new** (it is already documented in `research/subagent_device_gates.md`
§0.5, §4.3.1, C2) and it is **not reachable**: hardware probe282 and the
mp3 open probes returned `open("/dev/mp3") = -1` (`host.log:47466`,
`51911`, `51927`, `51987`). It therefore fails the stated reachability test and
is not re-reported as a candidate.

The fresh surfaces that were not covered by the listed prior audits are
`/dev/hmd_cmd`, `/dev/hmd_3da`, `/dev/fttrm`, `/dev/usbctl`, `/dev/acm`,
`/dev/dipsw`, and the `hid`/`deci` read/write paths. Every one of them is either
credential-gated, exact-fit, or bounded. The closest *defect-shaped* code is a
missing upper bound in the HMD 3DA report-cache read (`0x80d3bd3f`), but the
length is a fixed 0x200 report produced by the internal USB completion path,
not a WebContent-controlled length; it is a **latent hardening issue, not a
reachable primitive** ([H], §3.6).

The correct verdict for this lane is **negative**. Do not spend a boot on a
device-ioctl fuzz of the reachable set.

---

## 1. Method and fresh surface enumeration

1. Enumerated every `cdevsw` in the RW segment (`d_version == 0x17122009`,
   valid `d_name`, all `d_*` slots zero or text/RO pointers): **147 instances**
   (same count as `subagent_devices.md`). Resolved each `d_*` thunk to its
   target.
2. Recovered node mode from the `make_dev*` call site (the `r8d` /
   stack `push` immediate immediately before the call) and intersected that
   with the probe214 jail dirents. A jail node with a mode gated by `d_open` is
   still listed as gated, not reachable.
3. For every **jail node not already closed** by the prior audits, traced:
   - `d_ioctl` command switch and each `copyin`/`copyout`/`memcpy` sink;
   - `d_read`/`d_write` `uiomove`/ring paths;
   - the exact credential predicate on the entry path.
4. Every bound quoted below was re-read with Capstone 5.0.7 from the file slice
   (`VA − 0xffffffff80210000 + 0x10000`); jump tables were resolved from the
   absolute table base and the signed 32-bit entries.

### 1.1 New/uncovered jail nodes examined in this pass

| node | mode | cdevsw | d_open | d_ioctl / d_read / d_write | prior coverage |
|---|---:|---|---|---|---|
| `hmd_cmd` | 0666 | `0xffffffff827a5d48` | `0x80c169c0` | `0x80c16a60` / `0x80c16a00` / — | **new** (only hmd_snsr/3da/dist were named in `subagent_devices.md`) |
| `hmd_3da` | 0666 | `0xffffffff827a5f30` | `0x80c17180` | `0x80c171a0` / — / — | **new** |
| `fttrm` | 0666 | `0xffffffff81cf6458` | `0x805bf470` | `0x805bf4d0` | **new** (only the mode/open gate was noted in `hardware_results.md`) |
| `usbctl` | 0644 | `0xffffffff82e44f90` | — (no `d_open`) | `0x80ed0af0` | **new** |
| `acm` | 0644 | `0xffffffff81d28b90` | `0x807e4b90` | `0x807e4f40` | **new** |
| `dipsw` | *(mode not resolved)* | `0xffffffff82b0c0d8` | `0x80cf2960` | `0x80cf2980` | **new** |
| `hid` | 0666 | `0xffffffff82435630` | `0x808a3d30` | `0x808a3dd0` / `0x808a3dc0` (return 0) / — | **new** at branch level (prior note said "cap-62 at entry") |
| deci tty set | 0666 | `0xffffffff82434408` / `0xffffffff82434ed0` | `0x8089a8a0` / `0x808a1660` | **no d_ioctl**; read/write `0x8089add0`/`0x8089af20`, `0x808a1a20`/`0x808a1bb0` | **new** read/write check |
| `notification0/1/6/7` | 0666/0600 | `0xffffffff81d19820` | — | read `0x807874a0`, write `0x807875f0` | already closed in `subagent_notification_units.md` |
| `rng` | 0444 | `0xffffffff82787448` | `0x80aa9140` | `0x80aa9160` | already closed in `subagent_devfs_ioctl.md` §8 |

Nodes already closed by the listed prior audits (not re-litigated):
`camera/luke`, `sce_zlib`, all `hmd2_*`, `hmd_snsr`, `hmd_dist`, `gic`, `duid`,
`dce`, `bt`, `dbggc`, `gc`, `dmem0..2`, `a53mm`, `a53mmsys`, `null`, `zero`,
`random`, `urandom`, `ctty`, and the absent `sbl_srv`/`encdec`/`uvd`/`mp3` opens.

---

## 2. Result table — every candidate examined

| # | node | mode | handler | bug-shaped observation | sink | reachability | verdict / confidence |
|---:|---|---:|---|---|---|---|---|
| 1 | `hmd_3da` cmd `0x8010a049` | 0666 | `0x80c171a0` → `0x80d3bc80` | length at `[entry+0x208]` used by `memcpy` into a 0x230 stack buffer with **no explicit cap** (`0x80d3bd3f`) | kernel stack (memcpy) | open is a no-op (`0x80c17184 xor eax,eax`); ioctl has no cred test; node in jail `[X]` | **not a finding**: length is the fixed 0x200 HMD report size written by the internal completion callback, not a user field; no WebContent path sets it. **HYPOTHESIS only** |
| 2 | `hmd_3da` cmd `0x8010a03c` | 0666 | `0x80c171a0` → `0x80d3b790` | user length `[data+8]` (≤0xa000) → `copyin` (`0x80d3b86b`) → 0xa000 buffer | `malloc(0xa000)` (three slots, `0x80d3e594/e5bf/e5f8`) | same as #1 | **no bug**: `cmp esi,0xa000; ja` at `0x80d3b795`; allocation is exactly 0xa000 (`mov edi,0xa000`). **PROVEN** |
| 3 | `hmd_cmd` `0x8018a010` | 0666 | `0x80c16a60` → `0x80d39210` | user buffer pointer + user max length (≤0x122) + second user out pointer | `copyout` 0x122 max (`0x80d392e1`) | open no-op, ioctl no cred test | **no bug**: `cmp esi,0x122; ja` at `0x80d39235`; copyout length is the object's own size ≤ request. **PROVEN** |
| 4 | `hmd_cmd` `0x8010a009` | 0666 | `0x80c16a60` → `0x80d38d30` | user length `[data+8]` → `copyin` | `malloc(len)` | same | **no bug**: `cmp edx,0x108; ja` at `0x80d38d35`; alloc/copy use the same `len`. **PROVEN** |
| 5 | `hmd_cmd` `0x8010a03c`-family | 0666 | `0x80c16a60` | fixed 8/0x10/0xc `copyin`/`copyout` | stack locals | same | **no bug** (`0x80d3b050`, `0x80d3b110`, `0x80d3af90`). **PROVEN** |
| 6 | `fttrm` | 0666 | `0x805bf4d0` | large command switch; two `copyin`s for commands `0x8010a03c/3d`-like paths | n/a | **not openable**: `d_open 0x805bf470` returns EPERM unless `cap62` (`0x805bf480`) or authid `0x4800000000001012` (`0x808113b0`) / `0x4800000000001013` (`0x808113d0`); all three false → `eax=1` at `0x805bf4b2`. WebContent authid is the `0x4800000010000004..13`/`0x4800000000001010` set `[X]` | **not reachable** (PROVEN static gate; cap62 assumed clear `[I]`) |
| 7 | `usbctl` | 0644 | `0x80ed0af0` | descriptor-copy loop uses user pointer `[data]`, count `[data+8]`, total length `[data+0xc]` | `copyout` 1/len bytes | open has no `d_open`; mode 0644 at `0x80ed0ab7` (`r8d=0x1a4`) so O_RDONLY is permitted | **no bug**: total is checked `cmp edx,0xfc` + `sub ecx,eax; jb` (`0x80ed0c8c..ca2`); the only write command `0x80045593` calls `priv_check(td,0xe)` at `0x80ed0bf3`. **PROVEN** |
| 8 | `acm` | 0644 | `0x807e4f40` | filters to encoded size 0x30 (`and eax,0x1fff0000; cmp eax,0x300000` at `0x807e4f63..68`), then 4 commands delegate | fixed 0x14 `copyin` (`0x80c732b3`), fixed 8 `copyout` (`0x80c738d7`) | open allocates 0x98 and copies the USB unit; no cred test; O_RDONLY allowed | **no bug in the reachable command set**. **PROVEN for the copied widths** |
| 9 | `dipsw` | *(mode unresolved)* | `0x80cf2980` | only commands on the no-cap62 branch are `0x40048806/7` and `0x40088808/9`, all read-only writes of 4 bytes to the ioctl buffer | stack/ioctl buffer | node in jail `[X]`; mode not recovered; even if 0644 it is read-only | **no bug**: all mutating commands are behind cap62 at `0x80cf29a1..af`; un-gated paths write ≤4 bytes (`0x80cf2b92`, `0x80cf2bc8`, `0x80cf2c21`). **PROVEN** |
| 10 | `hid` | 0666 | `0x808a3dd0` | huge command table; the real HID report/codec family `0x805f22c0` is reached only after `cap62` at `0x808a3f29..3c`; un-gated branches were sampled | fixed 0x14/8-byte copies (`0x80c732b3`, `0x80c738d7`) | open `0x808a3d30` returns 0 and creates a per-pid context; 0666, jail `[X]` | **no bug found**; full table not exhausted, but every un-gated copy seen is fixed-width. **PROVEN for sampled; INFERRED for the rest** |
| 11 | `deci_stdin/stdout`, `deci_tty*` | 0666 | no `d_ioctl` (`+0x38 == 0`) | d_write/read use `uiomove` | 0xe8 stack / 0x80 ring | open 0666, jail `[X]` | **no bug**: out `d_read` needs cap62 (`0x8089adde..f6`); out `d_write` chunks ≤0x7f (`0x8089afaf..c9`); in `d_read` passes uio_resid but the ring wraps modulo 0x80 (`0x80a274b5 lea edi,[rcx+0x80]`), so ≤0x80 into its 0x81 buffer; in `d_write` requires cap62 and reads 0xc. **PROVEN** |
| 12 | `mp3` | 0666 | `0x80c261b0` | known `0xc010b402` size-mask/copyin mismatch | heap | **not reachable**: `open("/dev/mp3") = -1` on hardware (host.log 47466/51911/51927/51987) | **known, not new, not reachable**. **PROVEN gate by [X]** |
| 13 | `uvd_dec/enc` | 0666 | `0x8069f7c0` | large KMD session surface | unknown | `open` returned -1 on hardware (`host.log:47466`); static gate needs authid `0x...100f/1016` or app-category | **not reachable**. **[X]/[P]** |
| 14 | `sbl_srv`, `encdec` | 0600 | `0x807acab0` / `0x808b53e0` | service ioctls | — | mode 0600 (`r8d=0x180` at `0x807ac9c6` / `0x808b5342`); uid 1 cannot open | **not reachable**. **PROVEN** |
| 15 | `ugen0.1` etc | symlink (DT_LNK) | unresolved target | — | — | probe214 shows `DT_LNK`; the 0666 creation at `0x80e69f93` (`push 0x1b6`) names `ugen%u.%u` but the symlink target's cdev/mode is not resolved statically | **not a finding**; would need a `readlink`/`fstat` probe to decide. **[H]** |

The remaining 0666/0644 jail nodes (`rng`, `notification`, `camera`, `gc`,
`dce`, `sce_zlib`, `hmd2_*`, `gic`, `duid`, `hmd_snsr`, `hmd_dist`) are already
closed by the prior audits and were not re-reported.

---

## 3. Instruction evidence for the new checks

### 3.1 `hmd_cmd` is an open 0666 surface with no cred gate

Creation (`0x80c16908..24`):
```
80c16908  lea rdi, [rip+...]        ; cdevsw hmd_cmd 0xffffffff827a5d48
80c1690f  lea r9,  [rip+...]        ; "hmd_cmd"
80c16916  mov r8d, 0x1b6            ; 0666
80c16924  call make_dev
```
`d_open 0x80c169c0` only tests the hardware record (`0x807eae00`) and feature
bit (`0x80cf2190(0)`) to set a global enable, then `xor eax,eax; ret`
(`0x80c169e3..e6`) — it never denies. `d_ioctl 0x80c16a60` reads
`td->td_proc->p_pid` (`0x80c16a81..85`) but performs no credential test before
the command switch. `d_read 0x80c16a00` is a fixed 4-byte `uiomove`
(`0x80c16a17 mov esi,4`).

### 3.2 `hmd_cmd` user-length paths are bounded

`0x8010a009` → `0x80d38d30` (length `[data+8]`):
```
80d38d30  mov eax, 0x81110009
80d38d35  cmp edx, 0x108
80d38d3b  ja  error                  ; len <= 0x108
80d38d6a  call malloc(len)
80d38d9b  call copyin(user, malloc, len)
```
`0x8018a010` → `0x80d39210` (max length `[data+8]`):
```
80d39235  cmp esi, 0x122
80d3923b  ja  error                  ; max <= 0x122
80d3925d  call malloc(0x122)
80d392e1  call copyout(obj, user, obj_len)   ; obj_len <= 0x122
```
Fixed widths: `0x80d3b050` (`mov edx,0x10`), `0x80d3b110` (`mov edx,8`),
`0x80d3af90` (`mov edx,0xc`).

### 3.3 `hmd_3da` 0x8010a03c — 0xa000 copyin into a 0xa000 allocation

Entry:
```
80d3b790  mov eax, 0x81110009
80d3b795  cmp esi, 0xa000
80d3b79b  ja  error
...
80d3b841  mov r13, [rip+...]        ; global 0xa000 staging buffer
80d3b862  mov rdi, r14              ; user source [data]
80d3b865  mov rsi, r13
80d3b868  mov rdx, r15              ; len <= 0xa000
80d3b86b  call copyin
```
The destination slots are allocated exactly 0xa000 in the attach path:
```
80d3e58d  lea rsi, [rip+...]
80d3e594  mov edi, 0xa000
80d3e59e  call malloc
80d3e5a3  mov [r14+0x70], rax
80d3e5a7  mov qword [r14+0x60], 0xa000
80d3e5bf  mov edi, 0xa000           ; second slot
80d3e5f8  mov edi, 0xa000           ; third slot
```
**Exact fit; PROVEN no overflow.**

### 3.4 `fttrm` — 0666 node but authid-gated open

```
805bf476  mov rdi, [rcx+0x140]      ; td_ucred
805bf480  call 0x80810f20           ; cap bit 62
805bf487  jne  success
805bf490  call 0x808113b0           ; authid == 0x4800000000001012
805bf497  jne  success
805bf4a0  call 0x808113d0           ; authid == 0x4800000000001013
805bf4a7  je   0x805bf4b2            ; all false
805bf4b2  mov eax, 1                ; EPERM
```
WebContent's authid is not `...1012`/`...1013` (`subagent_device_gates.md` §1
[P]/[X]); cap62 is inferred clear. The `0666` mode is therefore not reachable.

### 3.5 `usbctl` — bounded descriptor copy, privilege-gated setter

```
80ed0ab7  mov r8d, 0x1a4            ; 0644
80ed0c8c  cmp edx, 0xfc             ; entry length guard
80ed0c92  ja  next
80ed0ca0  sub ecx, eax
80ed0ca2  jb  error                 ; user total < header+payload
80ed0cXX  copyout 1 / len bytes to user pointer [data]
```
The only state-changing command:
```
80ed0bf3  mov rdi, gs:[0]
80ed0bfc  mov esi, 0xe
80ed0c04  call 0x80d052d0           ; priv_check(td, 0xe)
80ed0c11  mov eax, [rbx]            ; after privilege
80ed0c13  mov [rip+...], eax
```
No unchecked index or length.

### 3.6 `hmd_3da` 0x8010a049 — the one missing bound (latent only)

Command 0x8010a049 reaches `0x80d3bc80` with `rdi=[data]` (user out) and
`rsi=[data+8]` (second user out):
```
80d3bd0f  mov ecx, [rip+...]        ; global entry index
80d3bd15  and ecx, 0x3f
80d3bd1a  shl ecx, 9
80d3bd1d  lea ecx, [rcx+rdx*4]
80d3bd20  mov edx, [rcx+rax+0x208]  ; entry length
80d3bd27  test rdx, rdx
80d3bd2a  je  error
80d3bd30  lea r12, [rcx+rax+8]      ; 0x200 entry buffer
80d3bd35  lea rdi, [rbp-0x230]      ; 0x230 stack buffer
80d3bd3f  call memcpy               ; no cmp rdx,0x200 / 0x230
```
The entry buffer is exactly 0x200 (init `0x80d3bb00`:
`bzero(entry+8,0x200); [entry+0x208]=0`, stride 0x204, 64 entries). The only
writer of `[entry+0x208]` is the internal completion path
`0x80d3f080` (`0x80d3f1c5: mov [r15+0x200], eax`, where `eax` comes from
`0x80c93070`), not a user field. With the fixed 0x200 HMD report the copy is
safe. **This is a hardening gap, not a reachable write.**

### 3.7 `deci` read/write (no ioctl)

`deci5_tty_in` `d_read 0x808a1a20` passes `edx=[uio+0x18]` to
`0x80a27420`; the ring helper wraps the index modulo 0x80:
```
80a274b5  lea edi, [rcx+0x80]
80a274c0  and edi, 0xffffff80
```
so it copies ≤0x80 into the 0x81 stack buffer. `deci5_tty_in` `d_write`
requires cap62 (`0x808a1be1..e8`) and reads 0xc into a 0xc field.
`deci5_tty_out` `d_read` requires cap62 (`0x8089ade8..f6`); its `d_write`
chunks at ≤0x7f (`0x8089afaf..c9`) into a 0xe8 stack frame.

---

## 4. What was eliminated, and why (explicit)

* **`/dev/mp3` `0xc010b402`** — the real heap overflow
  (`orig` validated, masked to `alloc_sz`, then `copyin` uses the original
  `orig`: `0x80c26d95..e63`) is **already documented** in
  `subagent_device_gates.md` and is **hardware-closed** (`open = -1`). Not new,
  not reachable.
* **`/dev/uvd_dec`, `/dev/uvd_enc`** — `open = -1` on hardware (host.log 47466);
  static open gate needs authid `0x480000000000100f`/`...1016` or an app
  category (`0x8069f340..358`), which WebContent's authid does not satisfy.
* **`/dev/fttrm`** — 0666 but `d_open` requires cap62 or authid
  `0x4800000000001012`/`...1013`; all false → EPERM.
* **`/dev/sbl_srv`, `/dev/encdec`** — mode 0600.
* **`/dev/hid`** — 0666 and open succeeds, but the large HID report/codec
  dispatcher (`0x805f22c0`) is reached only after a cap62 test
  (`0x808a3f29..3c`); sampled un-gated branches copy fixed sizes
  (`0x80c732b3 mov edx,0x14`; `0x80c738d7 mov edx,8`; `0x80c72d10` is a
  table lookup, not a copy).
* **`/dev/dipsw`** — all write commands are behind cap62; the no-cap branch
  writes 4 bytes into the ioctl buffer only.
* **`/dev/usbctl`, `/dev/acm`** — bounded descriptor copy / fixed 0x14 copyin;
  the only mutating `usbctl` command is `priv_check(td,0xe)`.
* **`/dev/hmd_cmd`, `/dev/hmd_3da`** — new 0666 surfaces, but every
  user-length path has an exact bound (`0x108`, `0x122`, `0xa000` = allocation
  size), and the only missing bound (`0x80d3bd3f`) is fed by a fixed 0x200
  internal report, not a user field.
* **`/dev/deci_*`** — no ioctl; read/write bounded by 0x80 ring / 0x7f chunks /
  0xc header, and the privileged directions require cap62.
* **`/dev/notification*`, `/dev/rng`** — already closed by prior audits; the
  notification ring caps at 0xfffc and rng copies exactly 0x44.
* **`/dev/gc`, `/dev/dmem`, `/dev/dce`, `/dev/sce_zlib`, `/dev/camera`,
  `/dev/hmd2_*`, `/dev/gic`, `/dev/duid`** — explicitly out of scope by the
  prior audits; no new instruction-level defect was found on re-checking their
  entry paths, and none of them was re-reported.

---

## 5. Single best candidate / probe

**Best candidate: none.** There is no new reachable memory-safety bug, so there
is no exploit probe to justify. The one defect-shaped item (HMD 3DA
report-cache `memcpy` missing a 0x200/0x230 cap) is not driven by a
WebContent-controlled length and must not be probed with a large input: if the
length field were ever corrupted, the probe itself would be the overflow.

If the operator wants to keep the newly identified 0666 HMD lane open for a
future pass, the only non-destructive check is a **reachability-only** probe,
not a bug trigger:

```
fd = open("/dev/hmd_3da", O_RDWR);            // expected >= 0, jail node 0666
fstat(fd) -> st_mode (expect 0666)
arg = { .out = user_0x30 };                   // user buffer, 0x30 bytes
ioctl(fd, 0x8008a03d, &arg);                  // 0x80c171fe -> 0x80d3b9b0
// expected 0 and 0x2c bytes of fixed status copied to user_0x30.
// 0x81110004 = ENODEV means no HMD 3DA unit attached; still non-destructive.
```

Do **not** call `0x8010a049` on a buffer larger than 0x230 until the report
length field is independently proven ≤0x200; that is the one command with the
latent unchecked copy.

A second zero-risk check, only to resolve the `ugen` hypothesis, is
`readlink("/dev/ugen0.1")` and `fstat` of the target (probe214 reports DT_LNK;
the symlink target and its mode were not resolved statically). This is a
reachability question, not a bug.

---

## 6. PROVEN vs INFERRED vs HYPOTHESIS

**PROVEN (this pass, instruction-level):**

1. 147 cdevsw; the jail-visible node set above; `hmd_cmd` and `hmd_3da` are
   0666 with no-op/credential-free `d_open`.
2. `hmd_cmd` variable-length paths are capped at 0x108 (`0x80d38d35`) and
   0x122 (`0x80d39235`); fixed widths 0x10/8/0xc.
3. `hmd_3da` `0x8010a03c` caps at 0xa000 (`0x80d3b795`) and the three slot
   buffers are `malloc(0xa000)` (`0x80d3e594/e5bf/e5f8`); exact fit.
4. `fttrm` open requires cap62 or authid `...1012`/`...1013`; otherwise EPERM
   (`0x805bf480..b2`).
5. `usbctl` descriptor copy is length-checked (`0x80ed0c8c..ca2`) and its only
   setter is `priv_check(td,0xe)` (`0x80ed0bf3`).
6. `acm` filters to size-0x30 commands and copies fixed 0x14 / 8 bytes.
7. `dipsw` mutating commands are cap62-gated; un-gated commands write ≤4 bytes.
8. `deci` read/write bounds as in §3.7.
9. `/dev/mp3` is hardware-closed (`open = -1`) and its bug is already
   documented, so it is not a new/reachable candidate.

**INFERRED:**

1. WebContent's `cred+0x60` bit 62 is clear (same inference as every prior
   audit; not measured this pass).
2. The un-sampled `hid` branches are also fixed-size; the sampled set and the
   cap62 gate on the report family make a CPU write unlikely.
3. The HMD 3DA report length is the fixed 0x200 report size (the entry buffer
   is 0x200 and the completion path stores a transfer length); therefore
   `0x80d3bd3f` does not overflow in normal operation.

**HYPOTHESIS (not a finding):**

1. The HMD 3DA report-cache `memcpy` at `0x80d3bd3f` lacks an explicit
   `≤0x200`/`≤0x230` check; if the internal length field were ever corrupted
   or a future device reported a longer record, it would be a kernel stack
   overflow. No WebContent path sets that field today.
2. `/dev/ugen0.1` may resolve to a reachable 0666 ugen cdev; probe214 shows
   only a symlink, so this remains unresolved.

---

## 7. Limitations

* Reachability is the probe214 dirent set plus the static `make_dev` mode; the
  effective devfs mode was not re-measured for the new nodes. A node could be
  hidden by a per-jail devfs rule even if it appears in probe214.
* `hid` has ~100 command branches; this pass sampled the un-gated copy paths
  and verified the cap62 gate on the report family, but did not exhaust every
  helper. It is the one area where a future full table walk could still be
  productive, though no defect was found in the sampled set.
* `hmd_3da`'s report-cache producer (`0x80d3f080`) is a callback installed via
  the thunk `0x80479558`; its callers are not all enumerated, so the exact
  producer bound is inferred from the 0x200 entry size, not proven from the
  USB transfer descriptor.
* No concurrency/TOCTOU analysis was performed for the new nodes; the prior
  audits already cover the known zlib/DMEM/camera lifetimes.

---

## 8. Method / reproducibility

* cdevsw enumeration: scan the RW segment for `u32 0x17122009`, require a
  printable `d_name` and every `d_*` slot to be zero or a text/RO pointer;
  resolve `e9 rel32` thunks. 147 hits.
* Modes: read the `r8d`/`push` immediate at every `make_dev*` call site
  (script cross-check against `research/scratch/tmpopencode/nodes3.txt`).
* Instruction checks: Capstone 5.0.7 over `VA − 0xffffffff80210000 + 0x10000`;
  jump tables resolved from the `lea rcx,[rip+disp]` base and signed 32-bit
  entries; every bound quoted above was re-read, not taken from Ghidra.
* Hardware facts cited, not re-run: `host.log:41908` (jail dirents),
  `host.log:47466` (uvd/mp3/gc open results), `host.log:51911/51927/51987`
  (mp3 open -1), `research/subagent_device_gates.md` §1 (authids).
* No hardware, no commit, no upload. Only this file was written.
