# Subagent audit — `/dev/notification` unit expansion (PS5 14.00)

Status: **read-only static audit**. No exploit file changed, no commit, no console
run. This is the 2026-12-05 re-plan lane audit requested by the operator.

Target: retail PS5 14.00, `dump/kernel_1400/kernel_1400.elf` (build
`Sep  9 2026`, text base `0xffffffff80210000`, file offset
`VA - 0xffffffff80210000 + 0x10000` for file-backed text/data), and
`dump/libkernel_web.sprx` (`file = RVA + 0x4000` for the first LOAD).

Tags: **PROVEN** = re-derived here from dump bytes / instruction semantics, or
hardware-confirmed and cited. **INFERRED** = follows from the code but needs a
run. **HYPOTHESIS** = plausible, not established.

---

## 0. Short verdict and lane rank

The kernel notification ring is **safe**. Every user write is length-capped,
the ring is split-copied with explicit wrap handling, and the read path returns
`EAGAIN` or sleeps. There is no kernel memory-safety primitive in
`notification%d`.

The live surface is still the **privileged consumer**, but the previous probes
only tested **unit 0**. The driver creates **ten** units (`notification0..9`).
The jail exposes **0, 1, 6, 7**, and the cdevsw mode logic makes **units 6 and 7
0666** while **unit 1 is 0600**. No kernel producer in the 14.00 image writes to
units 1/6/7 (the kernel producers use 0, 2, 3, 4, 9). Units 6/7 are therefore
**userland-facing, 0666-in-cdevsw, jail-reachable channels with no kernel
producer** — a genuinely new notification surface, not a rerun of
probe442/443/444. Probe521 confirms the effective jail mode (unit 1 should fail
open with EACCES).

Lane rank for this session:

1. **(a) `/dev/notification` new unit/consumer — THIS AUDIT.** A confirmed
   cross-process write into a privileged consumer already exists for unit 0.
   Units 6/7 are untested, 0666, and have no kernel producer; their consumer is
   unknown and may not be the escaped-text unit-0 renderer.
2. **(b) private 14.10 / WebKit.** Broad and expensive. The 14.00-vs-Oct-27
   kernel diff's WebContent-adjacent logic changes (netcontrol dedupe, VM wiring
   loop, netgetiflist attribution) have already been reviewed and closed. No new
   concrete lead from the existing reports.
3. **(c) new deterministic EVFILT stale-task idea.** Closed for this session.
   The forced-dump control (`hw=1|oracle=0|maxf=0/0`) did not prove a queued
   victim survives close, and no pre-reclaim oracle currently exists. Reopening
   it needs a new ordering proof, which is lower confidence than the unit sweep.
4. **(d) re-check §3/§4.** No surface found open. The one apparent kernel-diff
   delta (`0x80738c20` / `0x807392b0`) is the netcontrol register path, already
   audited in `research/subagent_netcontrol.md` and closed.

---

## 1. The notification driver — units, layout, modes (PROVEN)

### 1.1 Ten units, one stride

The attach/init function is the loop ending at the `make_dev` call
`0xffffffff807873ce` (file `0x5873ce`). The loop constants:

```
80787388  4c 8d 3d 71 c8 09 03   lea r15,[rip+0x309c871]   ; 0xffffffff83823c00
8078738f  45 31 e4               xor r12d,r12d
80787392  31 db                  xor ebx,ebx
...
807873a0  8d 43 ff               lea eax,[rbx-1]            ; unit - 1
807873a3  41 b8 b6 01 00 00      mov r8d,0x1b6              ; 0666 default
807873a9  48 8d 3d 70 24 59 01   lea rdi,[rip+0x1592470]    ; 0xffffffff81d19820
807873b0  89 de                  mov esi,ebx                ; minor = unit
807873b2  4c 8d 0d 63 bb dc 00   lea r9,[rip+0xdcbb63]      ; "notification%d"
807873b9  89 1c 24               mov [rsp],ebx              ; vararg unit
807873bc  83 f8 02               cmp eax,2
807873bf  b8 80 01 00 00         mov eax,0x180              ; 0600
807873c4  44 0f 42 c0            cmovb r8d,eax              ; units 1,2 -> 0600
807873c8  31 d2                  xor edx,edx                ; uid 0
807873ca  31 c9                  xor ecx,ecx                ; gid 0
807873cc  31 c0                  xor eax,eax
807873ce  e8 fd 31 16 00         call 0xffffffff808ea5d0    ; make_dev
...
80787431  49 81 c4 40 00 01 00   add r12,0x10040
80787438  4d 89 ae a8 00 00 00   mov [r14+0xa8],r13         ; cdev->si_drv1 = softc
8078743f  49 81 fc 80 02 0a 00   cmp r12,0xa0280            ; 10 * 0x10040
80787446  0f 85 54 ff ff ff      jne 0xffffffff807873a0
```

`make_dev`'s ABI is `make_dev(devsw, minor, uid, gid, perms, fmt, ...)`
(`rdi, esi, edx, ecx, r8d, r9, stack`), matching the register use. Therefore:

| unit | cdevsw mode | jail node | kernel producer |
|---:|---:|---|---|
| 0 | 0666 | yes | yes (`0xc30`, type 0x64/0x65) |
| 1 | **0600** | yes (node present) | **no** |
| 2 | 0600 | no | yes (7/11-byte records) |
| 3 | 0666 | no | yes (up to 0x5000) |
| 4 | 0666 | no | yes (0x12c/0x1e8/0x458) |
| 5 | 0666 | no | no |
| 6 | **0666** | **yes** | **no** |
| 7 | **0666** | **yes** | **no** |
| 8 | 0666 | no | no |
| 9 | 0666 | no | yes (4 bytes) |

**PROVEN** for the unit count, stride, mode logic, and softc address.
**PROVEN** for "units 1,6,7 are in the jail `/dev`" from probe214
(`research/subagent_device_gates.md` §2).
**PROVEN** for "no kernel producer writes 1/6/7" from the complete caller scan of
`notification_write_from_kernel` below.

### 1.2 Softc and ring layout

For unit `n`, `softc = 0xffffffff83823c00 + n*0x10040`:

| offset | field |
|---:|---|
| `+0x00` | cdev/softc back-pointer (set by attach) |
| `+0x08` | `struct mtx` (per-unit ring lock) |
| `+0x28` | `u64` read pointer |
| `+0x30` | `u64` write pointer |
| `+0x38` | ring base (0x10000 bytes) |
| `+0x10038` | ring end |

The ring is a single 64 KiB circular byte buffer. A record is
`[u32 len][payload]`; `len` is the write length, not a user field. There is no
in-kernel type/target/callback parser. **PROVEN** from §1.1 and §2.

### 1.3 Kernel producer helper and the unit map

`0xffffffff80787100` (file `0x587100`) is
`notification_write_from_kernel(unit, buf, len, flags)`:

```
80787100  push rbp
80787110  movsxd rdi,edi
80787128  imul rax,rdi,0x10040
8078712f  lea rdi,[rip+0x309caca]     ; 0xffffffff83823c00
80787151  add rdi,rax                 ; softc
80787161  mov [rbp-0x48],rdx          ; uio_resid = len
80787165  lea rsi,[rbp-0x40]          ; stack uio
80787169  mov edx,ecx                 ; flags
8078716f  call 0xffffffff80787190     ; write core
```

A complete scan of every `call rel32` to `0xffffffff80787100` in the text
segment finds **26 call sites**. The unit/size pairs (read from the `edi`/`rdx`
setup at each site) include:

| unit | size | example caller / purpose |
|---:|---:|---|
| 0 | `0xc30` | GPU idle timeout `0x8053af3f`; other system events |
| 2 | 7 / 0xb | `0x8074087c`, `0x807408c6`, `0x80740927`, `0x80740a01` |
| 3 | variable (≤0x5000) | `0x80762e33` |
| 4 | `0x12c` / `0x1e8` / `0x458` / variable | unit-test / version records |
| 9 | 4 | `0x80877e3d` |

There is **no** call site with `edi = 1`, `6`, or `7`. **PROVEN**.

This is the key new fact: units 6/7 are not fed by the kernel. If they have a
consumer, it must be a userland producer/consumer protocol, and its parser is a
different code path from the kernel-fed unit-0 notifications that probes
442/443/444 exercised.

---

## 2. The write and read handlers are safe (PROVEN)

### 2.1 Write core `0xffffffff80787190` (file `0x587190`)

```
807871b7  mov rdx,[rsi+0x18]        ; uio_resid
807871bb  add rdx,3
807871bf  and rdx,~3
807871c3  lea rbx,[rdx+4]           ; record size
807871c7  cmp rbx,0xfffc
807871ce  ja  0xffffffff8078734a    ; EINVAL (0xc)
...
807871f2  lea rax,[r12+0x30]        ; &w
807871f7  lea r14,[r12+0x28]        ; &r
...
80787210  mov rcx,[rbp-0x58]        ; &w
80787214  mov rax,[r14]             ; r
80787217  mov rsi,[rcx]             ; w
8078721c  cmp rax,rsi
8078721f  setbe cl
80787222  sub eax,esi
80787224  shl ecx,0x10
80787227  lea eax,[ecx+rax-4]       ; free space
8078722b  cmp ebx,eax
8078722d  jle 0xffffffff8078726d    ; enough room
8078722f  test r13b,4               ; O_NONBLOCK
80787233  jne 0xffffffff807872cb    ; EAGAIN (0x23)
...
80787285  mov eax,[r13+0x18]        ; len = low 32 bits of resid
80787289  mov [rbp-0x34],eax
8078728c  call 0xffffffff80461810   ; bcopy(&len, w, 4)  [BSD arg order]
80787291  mov r12,[r15+0x30]        ; w
8078729c  add r12,4                 ; payload
807872a0  cmp rbx,r12
807872a3  cmovbe r12,r14            ; wrap payload to ring base
...
```

The user path caps the record at `0xfffc` and checks free space before copying.
The header `len` is the write resid (≤ `0xfff8`), so it is never negative from a
user write. **PROVEN**.

### 2.2 Read `0xffffffff807874a0` (file `0x5874a0`)

```
807874f0  mov rax,[rbp-0x38]        ; &r
807874f4  mov r12,[rax]             ; r
807874f7  cmp r12,[r15]             ; r == w?
807874fa  jne 0xffffffff8078752c
807874fc  test r13b,4               ; O_NONBLOCK
80787500  jne 0xffffffff8078756b    ; EAGAIN (0x23)
80787502  ... msleep ...
8078752c  movsxd r13,dword [r12]    ; len
80787530  lea rax,[r14+0x38]        ; ring base
80787534  add r14,0x10038           ; ring end
8078753b  add r12,4                 ; payload
8078753f  cmp r12,r14
80787542  cmovae r12,rax            ; wrap payload
80787546  lea rbx,[r13+3]
8078754a  and rbx,~3
8078754e  add rbx,r12               ; end
80787551  cmp rbx,r14
80787554  jae 0xffffffff80787572    ; split copy
...
80787556  call 0xffffffff8098fca0   ; uiomove(payload,len,uio)
...
807875bd  mov rdi,[rbp-0x38]        ; &r
807875c1  mov [rdi],rbx             ; r = end
```

The record length is read from the ring, the payload is wrapped and split-copied,
and the read pointer advances by the full record. The only malformed-length case
is a negative `len` written by a *kernel* producer; no user write can produce
one (the write cap is `0xfffc`, and the write path stores the resid, not a user
field). **PROVEN that the userland path is safe.**

A read with a user buffer smaller than the record copies only the resid and
still advances by the full record; that is data loss, not memory corruption.
`uiomove` (`0x8098fca0`) bounds against the uio resid. **PROVEN.**

### 2.3 No ioctl / mmap

The cdevsw at `0xffffffff81d19820` (name string `0xffffffff815bc652`
`"notification"`) has no ioctl/mmap entry in the devtable; the only entry points
are `d_read = 0x807874a0` and `d_write = 0x807875f0` (file `0x5875f0`, a 1-line
jump to the core). **PROVEN** from `research/scratch/tmpopencode/devtable.txt`
and `nodes3.txt`.

---

## 3. The 0xc30 record layout (PROVEN / observed)

The unit-0 producers build a fixed `0xc30` record in a static BSS buffer. Probe
442/443/444 and `payload.js`/`payload.base.js` use:

| offset | size | field |
|---:|---:|---|
| `+0x00` | 4 | type (`0x64` / `0x65` observed; `0` accepted) |
| `+0x10` | 4 | target (`0xffffffff` used) |
| `+0x2c` | 4 | flags (`1` used) |
| `+0x2d` | `0x400` | body (NUL-terminated text) |
| `+0x42d` | `0x803` | icon URI (e.g. `cxml://psnotification/tex_icon_system`) |

Header + body + icon = `0x2d + 0x400 + 0x803 = 0xc30`. The producers observed
here write the type at `+0` and format the body at `+0x2d`; the target/flags
fields are either zero or set by the producing subsystem's buffer setup.
**PROVEN** from the producer code, e.g.
`0x80caa961..0x80caa9bb` (type `0x65`, body at `+0x2d`, 0xc30 write to unit 0)
and `0x8053af1a..0x8053af3f` (same shape).

Observed consumer behavior (hardware-confirmed, runs 442/443/444):

- unit 0 records are drained within 1 s (`P442A/P443A read=-1 errno=35`);
- the body is rendered as **escaped text**, not HTML/printf;
- the icon `http://` URL is **not fetched** (`host.log` has no GET);
- a `cxml://psnotification/../../../../etc/passwd` icon did not crash the UI;
- a 0x400 non-NUL body did not crash the UI;
- type `0`, `0x64`, and `0x65` all displayed as text.

So the unit-0 consumer is a text renderer. **PROVEN for the observed inputs;
INFERRED that the parser bounds the body/icon.**

---

## 4. Why units 6/7 are a new surface (INFERRED)

- Their cdevsw mode is `0666` and the nodes appear in the jail `/dev`
  (probe214); the effective jail mode is confirmed by probe521.
- The 14.00 kernel never writes them (complete caller scan).
- They are therefore either (a) unused, (b) written by a userland process and
  read by a privileged consumer, or (c) written by a kernel module not in the
  dump. (a)/(c) make the probe a no-op; (b) is the new attack surface.
- The consumer of a userland-fed unit cannot be the same kernel-notification
  path that produced the escaped text for unit 0. It may be an app/game
  notification manager, a logger, a download/update UI, or the same shell with a
  different parser. **INFERRED, not proven.**

The minimal diagnostic is therefore not a parser fuzz. It is a **drain test**:
write one benign `0xc30` record to each exposed unit and ask whether a
privileged reader consumes it. If unit 6 or 7 returns `EAGAIN`, a new consumer
exists; only then is a field/type audit justified.

---

## 5. Minimal hardware probe proposal — probe521

**Shape:** one benign record per unit, nonblocking drain check. No parser-shaped
payload, no pointers, no kernel state change. The open and the write are split
into two rounds so the run-time fd is known before the write (the harness builds
the whole plan before executing it; a single round cannot use its own open
result as the next call's fd).

```
R0 open U0 | R1 write/read U0       ; unit 0 control (known live)
R2 open U6 | R3 write/read U6
R4 open U7 | R5 write/read U7
R6 open U1 | R7 write/read U1       ; mode control (expect EACCES)
R8 summary
```

Each write/read round:

```
write(fd, rec, 0xc30)        ; rec: type=0x65, target=0xffffffff, flags=1,
                             ;      body="GALB-UNIT<n>",
                             ;      icon="cxml://psnotification/tex_icon_system"
nanosleep(2 s)               ; probe442/444 drain within 1 s; 2 s is conservative
read(fd, rbuf, 0x2000)       ; nonblocking
```

Beacons:

```
P521O0 fd=..|err=..          ; open result per unit
P521U0 fd=..|w=..|rd=..|re=..
P521O6 / P521U6
P521O7 / P521U7
P521O1 / P521U1
P521  summary
```

Outcome semantics:

| observation | meaning |
|---|---|
| `read == -1`, `errno == 35 (EAGAIN)` after 2 s | a live consumer drained the unit |
| `read == 0xc30` (or >0) | no consumer drained the unit; the record is still in the ring |
| `open == -1`, `errno == 13 (EACCES)` | the node is not 0666 / the jail denies it (expected for unit 1) |
| `w != 0xc30` | write failed; log errno (ring full or device error), not a consumer result |
| console popup with `GALB-UNIT6/7` | the shell/consumer displayed the injected unit |

**Why it is safe:** only `open`/`write`/`read` on a `0666` character device
with a fixed `0xc30` buffer of zeros + text. No kernel pointer, no fd theft, no
`maxfilesperproc` write, no UAF. The worst case is that an out-of-dump consumer
parser mishandles the record and the shell/UI hangs or restarts; the operator
already tolerates crash/reboot and the console is a test unit. Do not run the
full sweep until the operator approves.

**Staging:** `document/en/ps5/src/poc/payload.probe521.js`, selected in
`index.html`. It is now set to `POC_ROUNDS = 9` for the full sweep; set it back
to `1` for a HOLD that only opens unit 0 and does not write. The probe does not
need the kernel slide.

---

### 5A. Hardware result (2026-12-06, runs 1519-1520)

Two full sweeps on fresh boots (`keyNonce=0x00100cde`, `0x00100fe0`) produced
the same result:

```
U0: w=3120|rd=-1|re=35   -> live consumer (control; on-screen "trc check: galb-unito")
U6: w=3120|rd=3120|re=0  -> no consumer; record retained
U7: w=3120|rd=-1|re=35   -> live consumer, silent (no GALB-UNIT7 popup)
U1: open=-1|err=13       -> 0600 confirmed (EACCES)
```

Unit 0 behaves as the known text renderer; the operator saw
`trc check: galb-unito`, i.e. the injected `GALB-UNIT0` body. Unit 6 is closed:
0666 but no reader. Unit 1 is confirmed 0600. **Unit 7 is a new live, silent
privileged consumer** — it drained the record without displaying the body.
The `P521O6 fd=8|err=35` line is a stale errno from the previous read; the fd is
valid (the `U6` write/read succeeded).

### 5B. Next probe — probe522, unit-7 field/type matrix

`document/en/ps5/src/poc/payload.probe522.js`, staged in `index.html` at
`POC_ROUNDS=9`:

```
R0 open U7
R1 type 0x65 baseline       body GALB-U7-T65
R2 type 0x64                body GALB-U7-T64
R3 type 0x00                body GALB-U7-T00
R4 type 0x66 (unknown)      body GALB-U7-T66
R5 type 0x65, target 0      body GALB-U7-TGT0
R6 type 0x65, flags 0       body GALB-U7-F0
R7 type 0x65, "%p.%p" body  body GALB-U7-FMT-%p.%p  (no %n)
R8 summary
```

Each test writes one benign `0xc30` record, sleeps 2 s, and does a nonblocking
read. `rd=-1/35` means the unit-7 consumer drained that shape; `rd=3120` means
it did not. The `%p.%p` body is a safe format-string probe (no `%n`); if the
consumer logs it through a printf-style path, the console/log should show hex
pointers. No pointers are supplied by us and no kernel state changes.

Do not re-probe unit 6; it is closed. Unit 1 is confirmed EACCES.

### 5C. Probe522 hardware result (2026-12-06, run 1521)

All seven unit-7 shapes drained:

```
P522O7 fd=5|err=0
T1 type 0x65 baseline   rd=-1/re=35
T2 type 0x64            rd=-1/re=35
T3 type 0x00            rd=-1/re=35
T4 type 0x66 unknown    rd=-1/re=35
T5 target 0             rd=-1/re=35
T6 flags 0              rd=-1/re=35
T7 body "%p.%p"         rd=-1/re=35
```

No unit-7 popup/debug message, no crash/OOM; the browser hung after the verdict.
The unit-7 consumer is a **generic silent sink**: it drains every tested shape
without visible output or type discrimination. The `%p.%p` body produced no
visible pointer output, so it is either not a printf-style logger or its output
is not observable. This is not a steerable parser surface.

**Notification lane closed for this session.** Unit 0 = bounded text renderer
(probe444); unit 6 = no consumer; unit 7 = silent sink; unit 1 = 0600/EACCES.
Do not spend more boots on type/field/no-NUL variants without a new observable
output channel.

---

## 6. Follow-ups (only if a unit drains)

1. **Unit/type matrix:** for the draining unit, write type `0`, `0x64`, `0x65`,
   and one unknown value (e.g. `0x66`) with a unique body marker; watch the
   console and `host.log`. This distinguishes "same text renderer" from a
   type-dispatched parser.
2. **Header field matrix:** vary `+0x10` (target) and `+0x2c` (flags) one bit at
   a time. A target value may select a different app/consumer; a flags bit may
   enable the icon fetch that unit 0 ignores.
3. **Icon no-NUL:** fill the entire `0x803` icon field with a non-NUL marker.
   This tests whether the consumer uses `strnlen`/`strncpy` or an unbounded
   `strlen` — the only remaining string-handling question not covered by
   probe444's body test.
4. **cxml path traversal / `file://` icon:** only after the unit is known to
   fetch/parse icons on a draining unit. Do not repeat the unit-0 http test,
   which already returned no GET.
5. If units 6/7 are silent, close this lane: the kernel producer scan and the
   mode map are then exhaustive, and the only remaining notification surface is
   the unit-0 text renderer, which probe444 already bounded.

---

## 7. Address / file-offset table

| item | VA | file |
|---|---:|---:|
| `notification_write_from_kernel` | `0xffffffff80787100` | `0x587100` |
| write core (`d_write` tail) | `0xffffffff80787190` | `0x587190` |
| attach loop / softc `lea` | `0xffffffff80787388` | `0x587388` |
| `make_dev` call | `0xffffffff807873ce` | `0x5873ce` |
| `d_read` | `0xffffffff807874a0` | `0x5874a0` |
| `d_write` | `0xffffffff807875f0` | `0x5875f0` |
| write error string | `0xffffffff814b4df0` | `0x12b4df0` |
| `"notification%d"` | `0xffffffff81552f1c` | `0x1352f1c` |
| `"notification"` cdevsw name | `0xffffffff815bc652` | `0x13bc652` |
| cdevsw | `0xffffffff81d19820` | `0x1b19820` (RW mapping) |
| softc array (unit 0) | `0xffffffff83823c00` | BSS |
| unit stride | `0x10040` | — |
| unit 0 producer (GPU idle) | `0xffffffff8053af3f` | `0x33af3f` |
| unit 0 producer (net state) | `0xffffffff80caa9bb` | `0xaaa9bb` |
| unit 4 producer | `0xffffffff8074087c` | `0x54087c` |
| unit 2 producer | `0xffffffff80740a01` | `0x540a01` |
| unit 9 producer | `0xffffffff80877e3d` | `0x677e3d` |

RW mapping used for the cdevsw file offset:
`file = VA - 0xffffffff81c95000 + 0x1a95000` (same convention as
`research/subagent_evfilt_dump_probe.md`).

---

## 8. PROVEN vs INFERRED summary

**PROVEN**

- Ten units, stride `0x10040`, softc base `0x83823c00`, ring `+0x38..+0x10038`,
  read/write pointers `+0x28/+0x30`, mutex `+8`.
- `make_dev` mode logic: units 1/2 = `0600`, all others = `0666`.
- Units 0,1,6,7 are the only jail-exposed nodes.
- The write path caps the record at `0xfffc`, checks free space, wraps and
  split-copies; the read path returns `EAGAIN`/sleeps when empty and advances by
  the full record. No userland memory-safety bug.
- No kernel producer writes units 1/6/7; the complete 26-call-site scan covers
  0/2/3/4/9.
- The 0xc30 unit-0 record layout (`type +0`, `target +0x10`, `flags +0x2c`,
  `body +0x2d[0x400]`, `icon +0x42d[0x803]`).
- Probe 442/443/444 observed the unit-0 consumer: drained, text-escaped, no
  icon fetch, no crash on the tested malformed fields.

**INFERRED**

- Units 6/7 are userland-facing channels with a consumer different from the
  unit-0 text renderer.
- A 0xc30 type-0x65 record is acceptable to that consumer (the length is valid
  for the device; the consumer may reject the type).
- The consumer of a silent unit is absent or not draining; a drained unit has a
  live privileged reader.
- The exact parser behavior for the icon and header fields on units 6/7.

**HYPOTHESIS**

- A unit-6/7 consumer may parse the body/icon with less escaping than the unit-0
  shell renderer (e.g. a logger or an app notification manager). This is the
  reason to test the drain before any parser fuzz.

---

*End of report. Read-only audit; no exploit or console changes.*
