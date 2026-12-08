# cdev `d_mmap` / `d_poll` / `d_read` / `d_write` + open-close lifetime audit — PS5 14.00

**Status:** read-only static subagent report, 2026-12-07. No hardware, no console,
no commit/push/upload, no file outside this report created or modified.

**Targets:** `dump/kernel_1400/kernel_1400.elf` (retail 14.00, build root
`J03984597`, Sep 9 2026) and `dump/kernel.elf` (14.22, `J04018345`, Oct 27 2026)
as a reference only. Both are ELF64 with the same three `PT_LOAD`s
(`0xffffffff80210000/0xce0000 @ +0x10000`,
`0xffffffff80ef0000/0xda5000 @ +0xcf0000`,
`0xffffffff81c95000/0x12dcc28 @ +0x1a95000`); for text
`file = VA − 0xffffffff80200000`. All disassembly below is Capstone 5.0.7 over
the raw file bytes. Every `d_*` slot is an `e9 rel32` CFI thunk; a handler VA is
the resolved target.

**Scope:** the surface not already closed by
`subagent_devioctl_fresh.md` (d_ioctl / d_read / d_write basics),
`subagent_sony_cdev_ioctl.md`, `subagent_dmem_ioctl.md`,
`subagent_dkqfilter_kn_hook.md`, `subagent_dev_mmap_phys.md`, and
`subagent_devices.md`: the *lifetime and validation* behavior of `d_mmap`,
`d_poll`, `d_read`, `d_write`, and `d_open`/`d_close` on nodes a uid-1
WebContent fd can actually see.

Confidence tags: **[P]** proven at instruction level in this image; **[X]**
confirmed on hardware in an earlier probe (cited, not re-run); **[I]**
inference; **[H]** hypothesis.

---

## 0. Verdict

**No new reachable kernel memory-safety bug exists on the remaining
`d_mmap` / `d_poll` / `d_read` / `d_write` / open-close surface of this image.**

The lane is closed by three independent facts, each re-verified here:

1. **Only six jail-visible nodes have a non-trivial `d_mmap`/`d_mmap_single`**
   (`hmd2_image`, `hmd2_cmd`, `hmd2_dist`, `camera`/`luke`, `gc`, `dmem`).
   `gc` and `dmem` are already closed; `hmd2_cmd`/`hmd2_dist` map one fixed
   device page and ignore `offset`; `camera` is a bounded read-only 32 MiB
   window; `hmd2_image` is a bounded `[0,0x30c000)` view of a 3 MiB kernel
   `malloc` buffer with an mmap refcount, and its read/free state machine is
   serialized on a busy byte. No handler turns a user offset into an arbitrary
   physical or kernel address.
2. **Only three reachable nodes have a real `d_poll`** (`random`, `deci5_tty_in`,
   `usbdev`). Every one uses a static or interface-lifetime `selinfo`; none is
   freed by `d_close` or by any WebContent-reachable ioctl. `bt`'s poll is
   unreachable because its `d_open` is denied by `0x80811260`.
3. **Every reachable `d_read`/`d_write` is a fixed-size or
   `uio_resid`-bounded copy.** The Sony streaming devices all use the same
   idiom: copy the producer's record into a global staging buffer (or use the
   mmap buffer) under a device mutex, set a global "busy" byte, drop the mutex,
   `uiomove`, re-take the mutex, clear busy, wakeup. The corresponding
   free/release paths wait on that same busy byte before freeing. `d_close`
   frees nothing for these nodes; per-open contexts are freed only by the
   `cdevpriv` destructor at final `fdrop`, and every in-flight syscall holds a
   file reference.

The closest defect-shaped item is a *latent* one: `hmd2_image`'s read copies
`node_size` bytes from a sub-buffer of the 3 MiB allocation **without an
explicit `≤ 0x104000` check**; `node_size` is written by the internal frame
producer, not by any WebContent-reachable field. It is a hardening gap, not a
reachable primitive.

**Do not spend a console boot on this lane.** The only genuinely open
reachability question is whether `/dev/hmd2_image` open succeeds for WebContent
(§7); even if it does, the mapping is a bounded driver buffer, not arbitrary
memory.

---

## 1. Inventory — 147 cdevsw, jail intersection

Independent rescan of the writable `PT_LOAD` for `u32 0x17122009` with a
printable `d_name` and every slot `+0x10..+0x78` NULL or a text/RO pointer:
**147 entries**, matching `subagent_devices.md`/`subagent_devioctl_fresh.md`.
`d_mmap = +0x48`; the live `d_mmap_single` is `+0x78` (confirmed again: only
`dmem`, `dmem_cnt`, `hmd2_image`, `dead` are non-NULL there, and
`make_dev` patches the rest with the `0x808ec800` `ENODEV` stub).

Jail dirents (probe214, `host.log:41908`) intersected with handlers:

| node | cdevsw | d_open | d_close | d_read | d_write | d_poll | d_mmap / +0x78 | disposition |
|---|---|---|---:|---|---|---|---|---|
| `random`/`urandom` | `0xffffffff8242c070` | — | — | `0x80817340` | `0x80817600` | `0x80817a00` | — | §4.1/§3.1 |
| `null` | `0xffffffff827909f8` | — | — | `0x80b1fcd0` | `0x80b1fce0` | — | — | trivial |
| `zero` | `0xffffffff82790ab8` | — | — | `0x80b1fc10` | `0x80b1fce0` | — | — (D_MMAP_ANON) | trivial |
| `dipsw` | `0xffffffff82b0c0d8` | `0x80cf2960` | `0x80cf2970` | — | — | — | — | ioctl-only, prior |
| `fd` (dir) | `0xffffffff82446190` | `0x8093c870` | — | — | — | — | — | **open returns ENODEV 0x13** |
| `stdin`/`stdout`/`stderr` | symlinks (probe214 type 0xa) | — | — | — | — | — | — | resolve to `/dev/fd/*`; ENODEV |
| `deci_stdin` | `0xffffffff82434ed0` | `0x808a1660` | `0x808a1970` | `0x808a1a20` | `0x808a1bb0` | `0x808a1e10` | — | §3/§4.2 |
| `deci_stdout`,`deci_tty*` | `0xffffffff82434408` | `0x8089a8a0` | `0x8089ab70` | `0x8089add0` | `0x8089af20` | — | — | §4.2 |
| `hmd2_cmd` | `0xffffffff82438168` | `0x808db150` (no-op) | `0x808db160` (no-op) | `0x808db170` (4 B) | — | — | `0x808dbd00` | §2.2 |
| `hmd2_imu` | `0xffffffff82438228` | `0x808dbdd0` | `0x808dbde0` | — | — | — | — | ioctl-only |
| `hmd2_track` | `0xffffffff82438528` | `0x808dc340 → 0x80bed580` | `0x808dc350 → 0x80bed6d0` (no-op) | `0x808dc360 → 0x80bed6e0` | — | — | — | §4.3 |
| `hmd2_leddet` | `0xffffffff824385e8` | `0x808dc4a0 → 0x809cb8e0` | `0x808dc4b0 → 0x809cbb60` (no-op) | `0x808dc4c0 → 0x809cbb70` | — | — | — | §4.3 |
| `hmd2_image` | `0xffffffff824386a8` | `0x808dc620 → 0x809afdf0` | `0x808dc630 → 0x809b0170` (no-op) | `0x808dc640 → 0x809b0ab0` | — | — | **`0x808dc750 → 0x809b1030`** | §2.1/§4.3 |
| `hmd2_gen_data` | `0xffffffff82438768` | `0x808dc760 → 0x80cf7bc0` | `0x808dc770 → 0x80cf7ef0` (no-op) | `0x808dc790 → 0x80cf7f00` | — | — | — | §4.3 |
| `hmd2_slam_trace` | `0xffffffff82438828` | `0x808dc880 → 0x8094eb30` | `0x808dc890 → 0x8094ece0` | `0x808dc8b0 → 0x8094ed30` | — | — | — | **open devkit-gated; §5** |
| `hmd2_gaze` | `0xffffffff824388e8` | `0x808dc960` | `0x808dc970` | — | `0x808dc980 → 0x80bd5490` | — | — | §4.4 |
| `ctty` | `0xffffffff8277f668` | `0x80a0dfb0` | — | — | — | — | — | **open returns ENXIO 6** |
| `hmd_cmd` | `0xffffffff827a5d48` | `0x80c169c0` | `0x80c169f0` | `0x80c16a00` (4 B) | — | — | — | §4.5 |
| `hmd_snsr`/`hmd_3da` | `0xffffffff827a5e70`/`0x827a5f30` | no-op | — | — | — | — | — | ioctl-only |
| `hmd_dist` | `0xffffffff827a5ff0` | `0x80c17230` | `0x80c17240` | — | — | — | `0x80c17250` | §2.2 |
| `sce_zlib` | `0xffffffff82786c70` | `0x80a98540` | `0x80a98700` | — | — | — | — | prior closed |
| `bt` | `0xffffffff82783310` | `0x80a5e5e0` | `0x80a5e6c0` | `0x80a5e6d0` | `0x80a5e820` | `0x80a5ee00` | — | **open EPERM** |
| `hid` | `0xffffffff82435630` | `0x808a3d30` | `0x808a3da0` | `0x808a3dc0` (returns 0) | — | — | — | §4.5 |
| `mp3` | `0xffffffff827a69e0` | `0x80c26060` | `0x80c26160` | — | — | — | — | open = −1 [X] |
| `dmem0..2` | `0xffffffff81cf7850` | `0x805da730` | `0x805da780` | — | — | — | `+0x78 0x805db140` | closed prior |
| `gc` | `0xffffffff824454b0` | `0x8092d0a0` | `0x8092e680` | — | — | — | `0x8092e740` | closed prior |
| `ajmi`/`ajm` | `0xffffffff82435f90`/`0x82436050` | yes | yes | — | — | — | — | ioctl-only |
| `dce` | `0xffffffff82434d90` | `0x808a0790` | `0x808a0a30` | — | — | — | — | ioctl-only |
| `rng` | `0xffffffff82787448` | `0x80aa9140` | `0x80aa9150` | — | — | — | — | ioctl-only |
| `dbggc` | `0xffffffff81cdc630` | `0x80547280` | `0x80547460` | — | — | — | — | ioctl-only |
| `sbl_srv`/`encdec` | `0xffffffff81d26d28`/`0x82436570` | yes | yes | — | — | — | — | 0600 |
| `uvd_dec`/`uvd_enc` | `0xffffffff81d06af0` | `0x8069f2e0` | `0x8069f740` | — | — | — | — | open = −1 [X] |
| `fttrm` | `0xffffffff81cf6458` | `0x805bf470` | `0x805bf4c0` | — | — | — | — | authid-gated |
| `duid`/`gic`/`acm` | see table | yes | yes | — | — | — | — | ioctl-only |
| `notification0/1/6/7` | `0xffffffff81d19820` | — | — | `0x807874a0` | `0x807875f0` | — | — | prior closed |
| `usbctl` (`usb`) | `0xffffffff82e44f90` | — | — | — | — | — | — | ioctl-only |
| `camera` (`luke`) | `0xffffffff82ac92a0` | `0x80cd41a0` | `0x80cd4240` | `0x80cd4260` | `0x80cd44c0` | — | `0x80cd6c80` | §2.3/§4.6 |
| `a53mm`/`a53mmsys` | `0xffffffff82780ca0`/`0x82780d80` | yes | yes | — | — | — | — | ioctl-only |
| `ugen*` (type 0xa symlinks) | `0xffffffff82e45270` *usbdev* | `0x80ecdf00` | **NULL** | `0x80ece3e0` | `0x80ece6d0` | `0x80ecee00` | — | §3.3/§4.7 |

`hmd2_reloc` and `hmd2_log` are not in the probe214 jail list; `hmd2_reloc` has
the same per-open `cdevpriv` shape and is out of reach.

---

## 2. `d_mmap` / `d_mmap_single`

Reachability and bounds, re-read from the image:

| node | method | target | user-controlled | check(s) | maps | verdict |
|---|---|---|---|---|---|---|
| `hmd2_image` | `+0x78` | `0x809b1030` | `*offset`, `size` | `offset < 0x30c000`, `size ≤ 0x30c000−offset` | fixed 3 MiB `malloc` buffer split into 3× `0x104000` | bounded; refcounted; read/free serialized (§2.1) |
| `hmd2_cmd` | `+0x48` | `0x808dbd00` | none (offset/nprot ignored) | none needed | one fixed `*global` page via `pmap_kextract` | fixed page; prior closed |
| `hmd2_dist` | `+0x48` | `0x80c17250` | none (offset/nprot ignored) | none needed | one fixed `*global` page | fixed page; prior closed |
| `camera` | `+0x48` | `0x80cd6c80` | `offset`, `nprot` | `(nprot & ~0x10)==1`, `offset < 0x1ff0001` | fixed 32 MiB init allocation | read-only bounded window; prior closed |
| `gc` | `+0x48` | `0x8092e740` | — | authid `0x808116b0`, `offset ≤ 0x3fff` | fixed 16 KiB ring | open = −1 [X], closed prior |
| `dmem` | `+0x78` | `0x805db140` | — | `0x80811260` deny-list first | DMEM container | EPERM [P]/[X], closed prior |
| `dmem_cnt`, `devstat`, `gsched_is`, `playgo`, `tty*`, `dead` | — | — | — | — | — | node absent / root-only / stub |

### 2.1 `hmd2_image` — bounded, refcounted, and the free waits for reads

`d_mmap_single` (`0xffffffff809b1030`):

```
809b103e  48 8b 06                 mov  rax,[rsi]        ; *offset
809b1044  48 2d 00 c0 30 00        sub  rax,0x30c000
809b104a  40 0f 93 c7              setae dil             ; offset >= 0x30c000 -> bad
809b104e  48 f7 d8                 neg  rax              ; 0x30c000-offset
809b1051  48 39 c2                 cmp  rdx,rax          ; size
809b1054  0f 97 c0                 seta al               ; size > remainder -> bad
809b1057  40 08 f8                 or   al,dil
809b105a  b8 16 00 00 00           mov  eax,0x16         ; EINVAL
809b105f  0f 85 9b 01 00 00        jne  809b1200
...
809b1077  e8 64 de 1e 00           call 80b9eee0         ; malloc(0x10) handle
809b108d  lea  rdi,[rip+..]         ; 0x83c112e0, device mutex
809b10d4  ff 05 ca 02 26 03        inc  dword [83c113a4] ; mmap refcount
809b1122  e8 59 b8 f9 ff           call 8094c980         ; cdev_pager_allocate(handle,3,...)
```

The free path is the `0x2000bf85`/`0x2000bf86`/`0x8010bf87` state machine
`0xffffffff809b0210`; before it can free the 3 MiB buffer it executes

```
809b0341  80 3d 60 10 26 03 00     cmp  byte [83c113a8],0  ; read-busy
809b0348  ...  lock/unlock + msleep loop while busy != 0
809b067c  83 3d 21 0d 26 03 00     cmp  dword [83c113a4],0 ; mmap refcount
809b0683  75 46                    jne  skip
809b0685  48 8b 3d 0c 0d 26 03     mov  rdi,[83c11398]     ; 3 MiB base
809b0691  e8 6a e8 1e 00           call 80b9ef00           ; free()
```

and the read (`0x809b0ab0`) sets/clears the same byte under the same mutex,
dropping the mutex only for the `uiomove`:

```
809b0c8c  c6 05 15 07 26 03 01     mov  byte [83c113a8],1  ; busy
809b0ca3  e8 f8 eb d1 ff           call 806cf8a0           ; unlock
809b0cb1  e8 ea ef fd ff           call 8098fca0           ; uiomove(sub-buffer,size,uio)
809b0cc1  e8 3a e6 d1 ff           call 806cf300           ; lock
809b0cc9  c6 05 d8 06 26 03 00     mov  byte [83c113a8],0  ; not busy
```

Because the busy byte is set under the mutex, and the state-machine free checks
it under the mutex and waits for it to clear, **a read cannot be inside
`uiomove` while that free runs**. `cdev_pager_allocate` holds a separate
refcount (`0x83c113a4`) for mappings, so the buffer is not freed under a live
mapping either.
The prior `subagent_dev_mmap_phys.md` verdict stands: category (a), fixed driver
buffer, not arbitrary physical/kernel memory.

The mmap error path that decrements the refcount to 0 and frees
(`0x809b1193`) does **not** check the read-busy byte, but it is unreachable:
`cdev_pager_allocate` (`0x8094c980`) only fails on a bad objtype (`0x8094c9a0`),
a non-page-aligned `foff` (`0x8094c9aa..b1`), an OBJ_MAX overflow
(`0x8094c9d5`), or a nonzero pager ctor result (`0x8094ca1f`). The hmd2_image
ctor is the stub `0xffffffff809b1d40: xor eax,eax; ret` (ops+8 at
`0xffffffff82763af8` → `0x80475868` → `0x809b1d40`), the mmap core supplies a
page-aligned `foff`, and the handler already enforces `offset < 0x30c000` and
`size ≤ 0x30c000−offset`, so none of those can trigger. The generic mmap core
rounds the file offset down before the pager sees it
(`0x80cdde27: 49 81 e4 00 c0 ff ff`, `and r12,~0x3fff`), so a non-aligned
`mmap` offset cannot be used to force the failure path either.

The pager destructor `0x809b1d60` also frees without testing the read-busy
byte, but it requires the deferred-release flag `0x83c113a1`
(`0x809b1d7b: 80 3d 1f f6 25 03 00`) and refcount 0. That flag is set by the
state machine only **after** its busy wait (`0x809b0341`) and only on the path
that clears the stream flag `[manager+0x47]` (`0x809b03c2`), and the start path
clears it again on the same slot-found path that sets the stream flag
(`0x809b02e4` and `0x809b0760`). A read checks `[manager+0x47]` before taking a
record (`0x809b0b8a`), so any state in which a read is allowed has `a1 == 0` and
no read can be in flight when the destructor's free condition is true.

### 2.2 `hmd2_cmd` / `hmd2_dist` — offset is ignored

```
808dbd09  e8 02 9f 52 00   call 80e05c10      ; *global page KVA from dev
808dbd0e  48 85 c0         test rax,rax
808dbd13  48 89 c7         mov  rdi,rax
808dbd16  e8 c5 0f 21 00   call 80aecce0      ; pmap_kextract
808dbd1b  48 89 03         mov  [rbx],rax     ; *paddr
```
```
80c17259  e8 52 48 12 00   call 80d3bab0      ; *global page KVA
80c17266  e8 75 5a ed ff   call 80aecce0      ; pmap_kextract
80c1726b  48 89 03         mov  [rbx],rax
```

`rsi` (offset) and `ecx` (nprot) are never read. The legacy per-page
`old_dev_pager_ctor` calls this once per user page, so a large mapping aliases
the *same* page at every index; it cannot walk into other physical memory.

### 2.3 `camera` — read-only, bounded

```
80cd6c86  89 c8                 mov  eax,ecx
80cd6c88  83 e0 ef              and  eax,~0x10
80cd6c8b  83 f8 01              cmp  eax,1          ; PROT_READ (or 0x11)
80cd6c8e  75 42                 jne  error
80cd6d0a  48 81 fe 01 00 ff 01  cmp  rsi,0x1ff0001  ; offset < 32 MiB + 0x4000
80cd6d11  72 3d                 jb   ok
```

The base is a boot-time 32 MiB allocation; the handler maps
`pmap_kextract(base+offset)` read-only. No write path, no user-selected base.

---

## 3. `d_poll`

Reachable pollers: `random`, `deci5_tty_in`, `usbdev`. (`bt` is gated at open;
`tty`/`console` 0600 and `ctty` returns ENXIO; `auditpipe`/`pass`/`log`/
`devctl`/`mbus`/`aout` are absent from the jail.)

| node | handler | state object | free/release of that object | verdict |
|---|---|---|---|---|
| `random` | `0x80817a00` | global `struct selinfo` at `0xffffffff8392a0d0` | none (BSS) | safe |
| `deci_stdin` | `0x808a1e10` | per-pid static slot, `0xffffffff83b437b8 + n*0x90` | `d_close` sets pid = −1, destroys callout, zeroes knlist; never frees the slot | static |
| `usbdev` | `0x80ecee00` | USB interface object, selinfo at `iface+0x30` | interface is looked up per call (`0x80ed0400`) and released (`0x80ed0650`); no WebContent teardown path | interface-lifetime |
| `bt` | `0x80a5ee00` | per-open `cdevpriv` | open denied by `0x80811260` | unreachable |
| `tty*` | `0x80838250` | static tty softc | console 0600 / ctty ENXIO / fd ENODEV | unreachable |

### 3.1 `random` — global selinfo

```
80817a16  48 8d 05 d3 34 4f 01  lea  rax,[rip+0x14f34d3] ; 0xffffffff8392a0d0
80817a27  48 8d 05 c2 b6 c5 ff  lea  rax,[rip-0x3a493e]  ; helper CFI range
80817a3a  48 8d 35 8f 26 11 03  lea  rsi,[rip+0x311268f] ; &global selinfo
80817a44  e8 07 01 ee ff        call 806f7b50            ; selrecord(td, si)
```
No free path touches it.

### 3.2 `deci5_tty_in` — per-pid static slot

```
808a1e40  4c 8b 25 71 19 2a 03  mov  r12,[rip+0x32a1971] ; slot table 0x83b437b8
808a1e5a  43 39 5c 2c c0        cmp  [r12+r13-0x40],ebx ; slot pid == p_pid
808a1e84  4b 8b 7c 2c c8        mov  rdi,[r12+r13-0x38] ; slot+8 (queue ptr)
808a1eba  e8 91 5c e5 ff        call 806f7b50            ; selrecord(td, slot)
```

The slot table is one boot allocation (`0xffffffff808a15d1:
mov edi,0x4800; call 0x80b641f0`); slots are never freed. A close can
invalidate a slot (`0x808a19ff: mov dword [entry],-1`) but the memory, the
`slot+8` queue pointer, and the embedded `selinfo` remain valid. No UAF.

### 3.3 `usbdev` — per-interface selinfo

```
80ecee29  e8 62 58 7d ff        call 806a4690        ; devfs_get_cdevpriv(&ctx)
80ecee9a  49 8b bf e8 00 00 00  mov  rdi,[r15+0xe8]   ; iface lock
80eceec9  e8 82 8c 82 ff        call 806f7b50        ; selrecord(td, iface+0x30)
```

The interface is resolved from the per-open context on every call and released
afterwards; `d_close` is NULL and the `cdevpriv` destructor runs only at final
`fdrop`. A poll syscall holds a file reference for the duration, so the
`cdevpriv` cannot be destroyed underneath it. The interface object itself is
USB-bus lifetime; no WebContent ioctl detaches a USB interface (`usbctl`'s only
setter is `priv_check(td,0xe)` at `0x80ed0c04`).

`bt` is closed by its open gate:
```
80a5e5f1  e8 6a 2c db ff   call 80811260   ; WebContent authid deny-list
80a5e5f8  b8 01 00 00 00   mov  eax,1      ; EPERM
80a5e600  0f 84 b2 00 00 00 je  return
```

---

## 4. `d_read` / `d_write`

All reachable handlers, with the length source and sink:

| node | r/w | handler | length source | sink / bound | verdict |
|---|---|---|---|---|---|
| `random` | r | `0x80817340` | `uio_resid`, rounded/capped `0x4000` | local `malloc(0x4000)` scratch + `uiomove` | bounded |
| `random` | w | `0x80817600` | `uio_resid`, `min(resid,0x4000)` | `malloc(0x4000)`, `uiomove` | bounded |
| `null`/`zero` | r/w | `0x80b1fc10`/`0x80b1fcd0`/`0x80b1fce0` | `uio_resid` | zero-fill / discard, chunked | stock |
| `deci_stdin` | r | `0x808a1a20` | `uio_resid` | 0x81 stack buf, ring pop ≤0x80, `strlen`, `uiomove` | bounded |
| `deci_stdin` | w | `0x808a1bb0` | user 0xc header, `len ≤ 0x80` | `uiomove` 0xc; **cap62 gate** | gated |
| `deci_stdout` | r | `0x8089add0` | `uio_resid/0xe8` records | fixed `0xe8` records; **cap62 gate** | gated |
| `deci_stdout` | w | `0x8089af20` | `iov_len`, 0x7f chunks | 0xe8 stack record | bounded |
| `hmd_cmd` | r | `0x80c16a00` | fixed 4 | `uiomove` 4 | bounded |
| `hmd2_cmd` | r | `0x808db170 → 0x80e0a4f0` | fixed 4 | `uiomove` 4 | bounded |
| `hmd2_track` | r | `0x80bed6e0` | producer record ≤ `uio_resid` | global staging, `memcpy`, `uiomove` | §4.3 |
| `hmd2_leddet` | r | `0x809cbb70` | producer record ≤ `uio_resid` | global staging, `memcpy`, `uiomove` | §4.3 |
| `hmd2_image` | r | `0x809b0ab0` | producer record size vs `uio_resid`; no explicit `0x104000` cap | 3 MiB sub-buffer, `uiomove` | §4.3 |
| `hmd2_gen_data` | r | `0x80cf7f00` | producer record ≤ `uio_resid` | global staging, `memcpy`, `uiomove` | §4.3 |
| `hmd2_gaze` | w | `0x80bd5490` | `uio_resid` capped `0x4000` | global node buffer, `uiomove` | §4.4 |
| `hid` | r | `0x808a3dc0` | — | `xor eax,eax; ret` (no copy) | no-op |
| `notification*` | r/w | `0x807874a0`/`0x807875f0` | user record ≤ `0xfffc` | ring, split copy | prior closed |
| `camera` | r | `0x80cd4260` | `resid ∈ {3,4}` | `uiomove` 4 | bounded |
| `camera` | w | `0x80cd44c0` | `resid == 1` | `uiomove` 1 | bounded |
| `usbdev` | r/w | `0x80ece3e0`/`0x80ece6d0` | USB transfer | per-open ctx, iface lookup | §4.7 |

### 4.1 `random`

```
80817660  49 81 fc 00 40 00 00  cmp  r12,0x4000
8081766f  4c 0f 43 e0           cmovae r12,rax        ; min(resid,0x4000)
80817676  e8 25 86 17 00        call 8098fca0         ; uiomove(scratch, r12d, uio)
```
Read: `round_up(resid,0x10)` capped at `0x4000`, generate into the same-size
scratch, `uiomove(scratch, min(gen,resid), uio)` (`0x80817592`). No retained
state between calls.

### 4.2 `deci` — the 0x80 ring and the `strlen` finish

`deci5_tty_in` read scans the per-pid slot under the slot mutex, zeroes a
0x81-byte stack buffer, pops bytes from the ring, then copies `strlen(buf)`:

```
808a1a60  4c 8b 2d 51 1d 2a 03  mov  r13,[rip+0x32a1d51] ; slot table
808a1a7a  45 39 64 1d 00        cmp  [r13+rbx],r12d     ; pid match
808a1ab0  ba 81 00 00 00        mov  edx,0x81
808a1ab7  4c 89 e7              mov  rdi,r12
808a1aba  e8 01 20 e0 ff        call 806a3ac0           ; bzero(buf,0x81)
808a1ac4  41 8b 57 18           mov  edx,[r15+0x18]     ; uio_resid
808a1ac8  41 8b 4c 1d 38        mov  ecx,[r13+rbx+0x38] ; ring flags
808a1ad0  e8 4b 59 18 00        call 80a27420           ; pop min(count,resid) bytes
808a1b07  e8 94 e1 0e 00        call 8098fca0           ; uiomove(buf, strlen(buf), uio)
```

The ring pop advances the head modulo `0x80`:
```
80a274b5  8d b9 80 00 00 00  lea  edi,[rcx+0x80]
80a274c0  83 e7 80           and  edi,0xffffff80
```
so at most 0x80 bytes are written into the 0x81-byte zeroed buffer; the final
byte stays NUL and `strlen` (`0x80a410f0`) cannot run past it. The read copies
once and returns; no partial-read state survives.

`deci5_tty_in` write is cap62-gated, then takes a user-supplied pid:
```
808a1be1  e8 3a f3 f6 ff        call 80810f20   ; cred+0x60 bit 62
808a1bea  48 83 7b 18 0c        cmp  qword [rbx+0x18],0xc
808a1c40  81 bd 4c ff ff ff 80 00 00 00  cmp dword [rbp-0xb4],0x80
808a1c0e  e8 8d e0 0e 00        call 8098fca0   ; uiomove(header,0xc,uio)
```
Without cap62 it returns `1` (EPERM).

`deci5_tty_out` read is also cap62-gated (`0x8089adef`), requires the device
state byte `0xf0` (`0x8089ae27`), and derives the copy length from `uio_resid`
(`n = resid / 0xe8` records) so `n*0xe8 ≤ resid`. Its write chunks at `0x7f`:
```
8089afaf  83 fb 7f              cmp  ebx,0x7f
8089afc2  44 0f 42 eb           cmovb r13d,ebx
8089afc9  e8 d2 4c 0f 00        call 8098fca0    ; uiomove(chunk, ≤0x7f, uio)
```

### 4.3 `hmd2` streaming reads — staging buffer + busy byte

`hmd2_track` (`0x80bed6e0`) is the representative:

```
80bed703  44 8b 6f 18           mov  r13d,[rdi+0x18]    ; uio_resid
80bed70b  e8 80 6f ab ff        call 806a4690           ; devfs_get_cdevpriv
80bed754  80 3d 06 c0 1f 03 00  cmp  byte [83de9761],0  ; read-busy
80bed7f9  48 8b 74 08 40        mov  rsi,[rax+rcx+0x40] ; producer record
80bed819  45 39 ee              cmp  r14d,r13d          ; size <= resid
80bed895  48 8b 3d bc be 1f 03  mov  rdi,[83de9758]     ; global staging buffer
80bed8a8  e8 33 34 87 ff        call 80460ce0           ; memcpy(staging,record,size)
80bed8b4  c6 05 a6 be 1f 03 01  mov  byte [83de9761],1  ; busy
80bed8dd  e8 be 23 da ff        call 8098fca0           ; uiomove(staging,size,uio)
```

`leddet` (`0x809cbbe4` busy check, `0x809cbd3b` memcpy) and `gen_data`
(`0x80cf7f74` busy check, `0x80cf80b3` memcpy) are the same function with
different globals. The staging and node buffers are 0x200-byte allocations made
by the per-family `*_init` helpers (`0x80bed0b0` for track: four `malloc(0x200)`
at `0x80bed0f5/119/13d/15d`) and released by the matching `*_deinit`
(`0x80bed280`). The only user-reachable caller of that pair is the hmd2_cmd
subsystem start/stop helper `0x808dbd40`, reached from the hmd2_cmd dispatcher
at jump-table target `0x808dbca5` **only after a cap62 test**:

```
808dbca5  48 8b bb 40 01 00 00  mov  rdi,[rbx+0x140]  ; td_ucred
808dbcac  e8 6f 52 f3 ff        call 80810f20         ; cred+0x60 bit 62
808dbcb1  85 c0                 test eax,eax
808dbcb3  74 17                 je   808dbccc         ; no cap62 -> 0x8a721003
808dbcbf  41 0f b6 3e           movzx edi,byte [r14]  ; user mode byte 1/2
808dbcc3  e8 78 00 00 00        call 808dbd40
```

`0x808dbd40(1)` calls track init `0x80bed0b0`, leddet init `0x809cb150` and
gaze start `0x80bd53f0`; `0x808dbd40(2)` calls the corresponding deinits. So a
privileged caller could free the track/leddet staging buffers from a *different*
device, but WebContent cannot reach it. The track deinit also waits on the
read-busy byte `0x83de9761` before freeing (see §5), so even a privileged
caller cannot free a buffer under a live read. The `0x2000bccb/cc` per-device
ioctls only set per-open flags (`0x80bed4bf`, `0x80bed546`).

`hmd2_image` (`0x809b0ab0`) reads directly from the mmap buffer's sub-region:

```
809b0c1c  mov  eax,[r14+0x10]         ; record index
809b0c24  4c 8b bc 08 80 00 00 00  mov r15,[rax+rcx+0x80] ; sub-buffer ptr
809b0c3a  45 39 ec                 cmp  r12d,r13d         ; size <= uio_resid
809b0c8c  c6 05 15 07 26 03 01     mov  byte [83c113a8],1 ; busy
809b0cb1  e8 ea ef fd ff           call 8098fca0          ; uiomove(sub-buffer,size,uio)
```
The free path waits on `0x83c113a8` (§2.1), so this is safe. The only missing
bound is `size ≤ 0x104000` (the sub-buffer size); see §6 #1.

### 4.4 `hmd2_gaze` write

```
80bd54b0  3d 00 40 00 00        cmp  eax,0x4000
80bd54bd  0f 42 d8              cmovb ebx,eax           ; len = min(resid,0x4000)
80bd54fe  e8 9d a7 db ff        call 8098fca0          ; uiomove(global, len, uio)
```
No free/realloc; the node fields written afterwards are fixed offsets in the
global ring.

### 4.5 `hmd_cmd` / `hmd2_cmd` / `hid`

```
80c16a0d  48 89 f2           mov  rdx,rsi
80c16a17  be 04 00 00 00     mov  esi,4
80c16a1c  e8 7f 92 d7 ff     call 8098fca0      ; uiomove(global,4,uio)
```
`hmd2_cmd` read is identical (`0x80e0a507/50c`). `hid` read is
`0x808a3dc4: 31 c0; c3` — returns 0 without touching `uio`.

### 4.6 `camera` read/write

```
80cd4392  48 8b 43 18        mov  rax,[rbx+0x18]   ; uio_resid
80cd439c  48 83 c0 fd        add  rax,-3
80cd43a0  48 83 f8 01        cmp  rax,1            ; resid must be 3 or 4
...
80cd44a6  e8 f5 b7 cb ff     call 8098fca0         ; uiomove(softc+0x64,4,uio)
```
```
80cd4544  48 83 7b 18 01     cmp  qword [rbx+0x18],1 ; write: exactly 1 byte
80cd455b  e8 40 b7 cb ff     call 8098fca0           ; uiomove(&b,1,uio)
```

### 4.7 `usbdev` (ugen)

Read/write resolve the per-open `cdevpriv`, look up the USB interface, and
transfer through the standard ugen path:
```
80ece409  e8 82 62 7d ff   call 806a4690   ; devfs_get_cdevpriv
80ece423  e8 d8 1f 00 00   call 80ed0400   ; get interface
80ece6f9  e8 92 5f 7d ff   call 806a4690   ; write path
```
The context is per-open and freed by the `cdevpriv` destructor at final
`fdrop`; every read/write syscall holds a file reference. There is no
user-supplied length beyond `uio_resid`.

---

## 5. `d_open` / `d_close` lifetime

**No reachable `d_close` frees an object that a live `d_read`/`d_write`/`d_poll`
is using.**

| node | open allocation | close behavior | in-flight protection |
|---|---|---|---|
| `hmd2_track` | `devfs_set_cdevpriv(ctx, dtor)` at `0x80bed66e` | `xor eax,eax; ret` (`0x80bed6d0`) | dtor only at `fdrop`; syscall holds file ref |
| `hmd2_leddet` | `devfs_set_cdevpriv` | no-op (`0x809cbb60`) | same |
| `hmd2_gen_data` | `devfs_set_cdevpriv` | no-op (`0x80cf7ef0`) | same |
| `hmd2_image` | `devfs_set_cdevpriv` | no-op (`0x809b0170`) | same + busy/refcount §2.1 |
| `hmd2_slam_trace` | `devfs_set_cdevpriv` | `0x8094ece0`: if owner pid, `0x8094e930(1,1,pid)` frees 4×0x80000 buffers | open devkit-gated; free waits on `0x83bdacb1` read-busy (`0x8094e979`), read sets/clears it under lock (`0x8094ef04`/`0x8094ef45`) |
| `deci_stdin` | static per-pid slot | `0x808a1970`: pid=−1, callout destroy, knlist zero | slot memory static; read/write/poll lock slot |
| `deci_stdout` | static softc | counters only | static |
| `random`/`null`/`zero` | none | none | — |
| `camera` | per-unit object + refcount | `0x80cd4240`: lock/refcount only | read refcounts `+0x58` |
| `usbdev` | `malloc(0x30)` ctx + `set_cdevpriv` (`0x80ece20d`) | **NULL**; dtor at `fdrop` | file ref |
| `hid`/`notification` | static | prior closed | — |

`hmd2_*` opens also enforce **one fd per pid per device**: the open scans a
small global pid array and returns `0x8a721007` if the caller's pid is already
present (e.g. `0x80bed5e0/5f8` for track). That is an additional barrier to
same-pid multi-fd races.

`hmd2_track`/`hmd2_leddet` staging buffers can additionally be freed from the
**hmd2_cmd** subsystem stop helper `0x808dbd40(2)` (a different cdev!).
That call is cap62-gated (`0x808dbcac`, §4.3) and the track deinit waits on the
read-busy byte `0x83de9761` at `0x80bed2c6` before freeing (leddet's deinit
`0x809cb320` does the same for `0x83c6f161` at `0x809cb369`). It is therefore
closed twice: no unprivileged caller, and no free under a live read.

`hmd2_slam_trace` open is the only `d_close` that frees anything. It is not
retail-reachable: after the cap62/authid short-circuits it requires
`0x80cf25f0() != 0`:
```
8094eb85  e8 66 3a 3a 00   call 80cf25f0
8094eb8a  85 c0            test eax,eax
8094eb8c  0f 84 e9 00 00 00 je 8094ec7b   ; return 0x8a721003
```
`0x80cf25f0` is the devkit/testkit hardware-ID predicate (it compares a
hardware ID word against `0xa302/0x8202`, `0x8102/0xa202`, `0xa902` at
`0x807eaee0`/`0x807eae00`/`0x807eb200`), which is 0 on retail **[I]** (the gate
is not hardware-probed here). Even if the gate
were bypassed, the free waits on the read-busy byte, so the read is not
use-after-free (§6 #3).

---

## 6. Ranked candidates

There is **no PROVEN reachable candidate**. The ranked list contains only
latent or already-known shapes, ordered by how close they are to a primitive.

| # | node | handler VA | user-controlled field | effect if the precondition held | reachability | confidence |
|---|---|---|---|---|---|---|
| 1 | `hmd2_image` read | `0x809b0ab0` | none (record size is producer-set) | `uiomove` of `node_size` bytes from a `0x104000` sub-buffer without an explicit `≤0x104000` check; could read into the next sub-buffer or past the 3 MiB `malloc` | node present; open gate `0x809afdf0` not probed | **HYPOTHESIS** (latent OOB read) |
| 2 | `hmd2_image` mmap | `0x809b1030` | `offset`, `size` | RW user mapping of a 3 MiB **kernel `malloc` buffer** (driver image buffer), bounded `[0,0x30c000)` and refcounted | node present; open unprobed | **PROVEN mapping / INFERRED reachability** — capability, not arbitrary kernel memory |
| 3 | `hmd2_slam_trace` close | `0x8094ece0` → `0x8094e930` | none (owner pid) | frees 4×`0x80000` global DMA buffers when the owner pid closes; another pid's read could race | open requires devkit/testkit `0x80cf25f0()!=0`; free **waits** on read-busy `0x83bdacb1` | **PROVEN shape / gate INFERRED** — closed twice over |
| 4 | `hmd2_track`/`leddet` cross-device free | `0x808dbd40` → `0x80bed280`/`0x809cb320` | user mode byte `[r14]` (1/2) | frees the 0x200 staging buffers used by track/leddet reads | reached only after cap62 at `0x808dbcac`; track/leddet deinits wait on read-busy `0x83de9761`/`0x83c6f161` (`0x80bed2c6`/`0x809cb369`) | **PROVEN shape / cap62-gated [I]** — closed twice |
| 5 | `deci_stdin` read/poll | `0x808a1a20`/`0x808a1e10` | none | per-pid slot reused by another pid while a read/knote still references it; data/event mixing between sessions | 0666, open OK | **HYPOTHESIS** — not kernel memory, DoS/data-mix only |

Notes:

* #1 is the same class as the previously reported `hmd_3da` report-cache
  `memcpy` (`0x80d3bd3f`): an internal producer's length used without a cap.
  The producer is the HMD2 USB/vision path, not WebContent.
* #2 is the `hmd2_image` mapping already documented in
  `subagent_dev_mmap_phys.md` §3.3. It is a fixed driver buffer, not
  arbitrary physical memory. A user can write the image buffer; the driver
  consumes it as an image, not as a command/descriptor buffer.
* #3: the free path even waits on the read-busy byte, so the shape is not a
  UAF at instruction level. It is listed only because it is the one `d_close`
  in the set that frees.
* #4 is the only cross-device free path found. It is reached from
  `hmd2_cmd`, not from the track/leddet fds; the cap62 check at `0x808dbcac`
  is the primary blocker, and the track deinit's busy-wait is the second.

---

## 7. Best safe oracle

No candidate justifies a probe. If an operator still wants the strongest
reachability datum, the zero-side-effect oracle is the `hmd2_image` lifetime
sequence (this is the residual named in `subagent_dev_mmap_phys.md` and does not
test a new bug):

```
fd = open("/dev/hmd2_image", O_RDWR);           // expect >=0 if the hw-id gate passes
if (fd >= 0) {
    ioctl(fd, 0x2000bf85, 0);                   // init: malloc(0x30c000), state=allocated
    p = mmap(NULL, 0x1000, PROT_READ, MAP_SHARED, fd, 0);   // expect valid VA
    r = ioctl(fd, 0x2000bf86, 0);               // release: must refuse while refcount>0
    // expected: mmap still readable; release does not free under a live mapping
    munmap(p, 0x1000);
    ioctl(fd, 0x2000bf86, 0);                   // now release may free
    close(fd);
}
```

Expected: a valid mapping; the first release does not corrupt the mapping.
A crash or a mapping that changes contents after the first release would mean
the refcount/busy discipline moved; stop and re-read `0x809b0341`/`0x809b067c`.
This is not a new primitive and is **not worth a dedicated boot**.

---

## 8. Explicitly ruled out

* **`dmem` / `dmem_cnt` / `devstat` / `gsched_is` / `playgo` mmap** — closed in
  `subagent_dev_mmap_phys.md`/`subagent_dmem_ioctl.md`: `dmem` is blocked by
  `0x80811260` (`0x805db195`), the `dmem_cnt`/`devstat`/`gsched_is`/`playgo`
  nodes are absent, `tty` is root-only.
* **`gc` mmap** — `open = −1` [X]; handler also has `0x808116b0` authid and
  `offset ≤ 0x3fff` (`0x8092e767`, `0x8092e77c`).
* **`camera` mmap** — read-only 32 MiB device window, `offset < 0x1ff0001`
  (`0x80cd6c88..8e`, `0x80cd6d0a..11`).
* **`hmd2_cmd`/`hmd2_dist` mmap** — offset/nprot ignored, one fixed page
  (`0x808dbd09`, `0x80c17259`); aliasing only.
* **`bt` read/write/poll** — open denied by `0x80811260` at `0x80a5e5f1`.
* **`tty`/`console`/`ctty`/`fd`/`stdin`/`stdout`/`stderr`** — `console` 0600;
  `ctty` open returns ENXIO (`0x80a0dfb4`); `FD` open returns ENODEV
  (`0x8093c87d`); stdio are symlinks into the `fd` directory.
* **`mp3`** — open = −1 [X]; known `0xc010b402` bug is not reachable
  (`subagent_devioctl_fresh.md` §0).
* **`uvd_dec/enc`, `sbl_srv`, `encdec`, `fttrm`** — open gates (authid/mode)
  documented in `subagent_device_gates.md`; no read/write/poll/mmap anyway.
* **`notification*` read/write** — prior `subagent_notification_units.md`:
  record ≤`0xfffc`, free-space check, wrap split, `uiomove` resid bound.
* **`sce_zlib`** — prior `subagent_zlib_dma_lifetime.md`/`dkqfilter` reports;
  no d_read/d_write/d_poll/mmap in this cdevsw (ioctl + kqfilter only).
* **`hmd2_imu`, `hmd2_3da`, `hmd2_snsr`** — ioctl-only (no
  d_read/d_write/poll/mmap); prior audits. **`hmd2_dist`** is mmap-only
  (§2.2).
* **`hmd2_reloc`, `hmd2_log`** — not in the probe214 jail dirents.
* **`hid` read** — `0x808a3dc4: 31 c0; c3` (no copy).
* **`hmd_cmd` / `hmd2_cmd` read** — fixed 4-byte `uiomove`
  (`0x80c16a17`, `0x80e0a507`).
* **`random` read/write** — `min(resid,0x4000)` into a `0x4000` scratch
  (`0x80817660..76`, `0x8081758f..92`).
* **`null`/`zero`** — stock zero-fill/discard.
* **`ajmi`/`ajm`/`dce`/`rng`/`dbggc`/`duid`/`gic`/`acm`/`usbctl`/`a53mm`/
  `a53mmsys`** — no d_read, d_write, d_poll or d_mmap in the cdevsw.
* **`deci5_tty_in` write / `deci5_tty_out` read** — cap62 gate
  (`0x808a1be1`, `0x8089adef`); without it EPERM.
* **`deci5_tty_in` read/poll, `random` poll, `usbdev` poll** — static slot /
  global selinfo / interface lookup; no free path under a live caller.
* **`hmd2_slam_trace`** — devkit-gated open and a busy-wait on free; no UAF.
* **`hmd2_track`/`hmd2_leddet` cross-device free** — `hmd2_cmd` subsystem stop
  `0x808dbd40(2)` is cap62-gated (`0x808dbcac`) and the track deinit waits on
  `0x83de9761` (`0x80bed2c6`, leddet `0x83c6f161` at `0x809cb369`); the per-device `0x2000bccb/cc` ioctls only set
  flags (`0x80bed470`/`0x80bed500`).

---

## 9. 14.22 cross-check (`dump/kernel.elf`)

The 14.22 build is laid out identically (same three LOADs, same file size) but
recompiled, so addresses shift. The cdevsw set is unchanged; every handler
spot-checked below exists and is structurally identical:

| item | 14.00 | 14.22 | result |
|---|---|---|---|
| `hmd2_image` `+0x78` | `0x809b1030` | `0x809b2a30` | same `sub rax,0x30c000` / `setae` / `cmp rdx,rax` at `+0x14..+0x2f`, same `malloc(0x10)`, same `inc` refcount, same `cdev_pager_allocate` |
| `hmd2_image` read busy wait | `0x809b0341` | `0x809b1d41` | same `cmp byte [busy],0` + msleep loop |
| `hmd2_image` init/free | `0x809b0210` | `0x809b1c10` | same order: busy wait `0x809b1d41`, refcount `cmp dword [0x83c113a4],0` at `0x809b207c`, `free` at `0x809b2091` |
| `deci5_tty_in` poll | `0x808a1e10` | `0x808a30c0` | same slot table scan, same `[slot+8]` load, same `selrecord` |
| `random` poll | `0x80817a00` | `0x80818160` | same global `selinfo` (`0xffffffff8392a0d0` region) and `selrecord` |
| `usbdev` poll | `0x80ecee00` | `0x80ed2550` | same `devfs_get_cdevpriv` + `selrecord(iface+0x30)` |
| `deci5_tty_in` read | `0x808a1a20` | `0x808a2cd0` | same 0x81 bzero / ring pop / `strlen` / `uiomove` idiom |
| `hmd2_slam_trace` open gate | `0x8094eb30` | relocated | same cap62/authid/`0x80cf25f0` structure |
| `hmd2_*` closes | no-op | no-op | unchanged |

No 14.22 tightening or removal was found in this lane. This is consistent with
the standing note that the private bug survives through 14.23: this surface is
not where it lives.

---

## 10. Next step and boot decision

**Next step:** retire this lane. The only unmeasured fact is whether
`/dev/hmd2_image` open succeeds for WebContent (`0x809afdf0` requires
`cap62 == 0`, authid not `0x...101a/b/c`, `0x80cf25f0() == 0`, and
`proc+0x4af` low bits clear (bit 0 in one branch, bits 0 and 2 in the other).
That is a reachability datum, not a bug, and it is
already the residual step in `subagent_dev_mmap_phys.md` §6.

**Worth a console boot? No**, not for this lane. If a boot is already scheduled
for another reason, the 4-line `open`/`init`/`mmap`/`release` oracle in §7 can
be piggybacked at zero risk, but a negative result is expected and a positive
one still yields only a bounded 3 MiB driver-buffer window.

---

## 11. Reproducibility

* cdevsw scan: writable `PT_LOAD` at file `0x1a95000`, `u32 0x17122009`,
  printable `d_name`, slots `+0x10..+0x78` NULL or in
  `[0xffffffff80210000,0xffffffff80ef0000)`; resolve `e9 rel32`. 147 hits.
* Jail reachability: probe214 dirents (`host.log:41908`,
  `[LOG] beacon P214 |d0=/dev:1344:...`), not re-measured.
* All quoted instructions were re-disassembled with Capstone 5.0.7 at the
  stated VAs from `kernel_1400.elf`; the 14.22 comparisons used the same
  method on `dump/kernel.elf` with its own cdevsw table (handlers shifted).
* Prior reports read and not re-litigated: `subagent_devioctl_fresh.md`,
  `subagent_devices.md`, `subagent_dev_mmap_phys.md`,
  `subagent_dmem_ioctl.md`, `subagent_sony_cdev_ioctl.md`,
  `subagent_dkqfilter_kn_hook.md`, `subagent_devfs_ioctl.md`,
  `subagent_zlib_dma_lifetime.md`, `subagent_media_save_consumer.md`,
  `subagent_device_gates.md`, `subagent_jail_consumers.md`,
  `subagent_notification_units.md`.
* No hardware, no commit, no upload; only this file was written.
