# Static audit — reachable `d_mmap` / `d_mmap_single` and physical/kernel maps, PS5 14.00

**Date:** 2026-12-06
**Target:** `dump/kernel_1400/kernel_1400.elf` (unslid; text `0xffffffff80210000`,
VA→file = VA − `0xffffffff80210000` + `0x10000`; data `0xffffffff81c95000` → file
`0x1a95000`). Capstone 5 and the repo helper scripts only. No hardware, no
commits, no source edits.
**Caller model:** WebContent, uid 1, `is_in_sandbox=1`, as established in
`research/subagent_devices.md` / `subagent_device_gates.md` / `hardware_results.md`.

---

## Verdict

**No reachable `d_mmap` or `d_mmap_single` maps arbitrary physical memory, kernel
VA or kernel memory outside a driver-owned buffer. The "one place a user mapping
can still be pointed at physical/device memory" is closed.**

The important new result is a **layout correction**: in this image the live
"single" mmap method is at **`cdevsw+0x78`**, not `+0x70`, and `vm_mmap_cdev`
calls it first. It is non-NULL on only four cdevsw entries:

| entry | handler | reachability |
|---|---|---|
| `dmem` (`/dev/dmem0..2`, 0777) | `0x805db140` | open **[X]**, mmap **denied by `0x80811260`** |
| `dmem_cnt` (`/dev/dmem/cnt*`) | `0x805d9cb0` | node **ABSENT [X]** |
| `hmd2_image` (`/dev/hmd2_image`, 0666) | `0x808dc750 → 0x809b1030` | node present **[X]**, not probed **[H]** |
| `dead` | `0x808eba90` (ENODEV stub) | no node |

All other devices get a `make_dev`-installed default at `+0x78` that returns
`ENODEV (0x13)`, so `vm_mmap_cdev` falls back to `vm_pager_allocate(OBJT_DEVICE)`
and the legacy `d_mmap` at `+0x48`. `hmd2_image`'s handler maps a **fixed 3 MiB
`malloc` buffer** (`0x83c11398`) with an `offset < 0x30c000` / `size ≤ 0x30c000-offset`
bound, and a refcount prevents the buffer being freed while mapped. That is
category (a) "fixed device buffer", not (b)/(c)/(d).

`dmem`'s `d_mmap_single` looks like the intended jackpot, but its **first
credential test is `FUN_80811260`**, the WebContent authid deny-list that already
closed `mmap_dmem`; it prints `"nonsecure WebCore process can't map DMEM."` and
returns `1 (EPERM)`. `mmap_dmem` and this path are the same gate.

---

## 1. Corrected `cdevsw` layout

Cross-checked against `g_dev`, `devstat`, `zlib` and `dead` (`D_VERSION_03 =
0x17122009`):

```
+0x00 d_version (int)     +0x04 d_flags (u_int)   +0x08 d_name
+0x10 d_open   +0x18 d_fdopen +0x20 d_close  +0x28 d_read  +0x30 d_write
+0x38 d_ioctl  +0x40 d_poll   +0x48 d_mmap   +0x50 d_strategy +0x58 d_dump
+0x60 d_kqfilter +0x68 d_purge +0x70 <single-slot A> +0x78 d_mmap_single (live)
```

* `d_mmap` is **`+0x48`** — confirmed by `devstat` (`0x82431580+0x48 → 0x8087ecb0`),
  `hmd2_cmd`, `camera`, etc.
* `vm_mmap_cdev` calls **`[dsw+0x78]`** (`call qword ptr [r10+0x78]` at
  `0xffffffff80cdf16c`), so `+0x78` is the live `d_mmap_single` in this fork.
* The earlier notes' `d_mmap_single = +0x70` is the *stock* stable/11 field. The
  Sony fork inserted a slot at `+0x70`; both `+0x70` and `+0x78` are
  NULL-defaulted by `make_dev`.
* `make_dev` (`0x808ea263`):

```
808ea263  cmp qword ptr [r13+0x78], 0
808ea268  je  808ea27a
          ... (D_NEEDGIANT variant)
808ea27a  lea rax, [rip - 0x470561]     ; 0x80479d20
808ea281  mov [r13+0x78], rax           ; -> 808ec800: mov eax,0x13; ret
```

`0x808ec800` is `mov eax,0x13 (ENODEV); ret`, which is exactly what makes
`vm_mmap_cdev` fall back to the device pager for ordinary devices. This resolves
the otherwise-impossible NULL call: the static table is patched by `make_dev` on
first device creation.

---

## 2. Every cdevsw with a non-NULL `d_mmap` (`+0x48`) — 11 entries, 10 targets

| device (`d_name`) | node / mode | WebContent | physical-base source | offset/size/prot checks | verdict |
|---|---|---|---|---|---|
| `devstat` | `/dev/devstat` 0444 | **ABSENT [X]** | `pmap_kextract(spp->stat)`, `malloc(PAGE_SIZE,M_DEVSTAT)` kernel heap page | `nprot == VM_PROT_READ`; `offset = N*0x4000` walks the statspage list; no numeric bound | kernel heap read only; node filtered out of jail |
| `dmem_cnt` | `/dev/dmem/cnt0..3` 0777 | **ABSENT [X]** | dmem container pages | container lookup by unit; scans extents for `[offset,offset+size)` | absent |
| `gc` | `/dev/gc` 0666 | **open = −1 [X]** | `*(softc+0x41148) + 0x4000 + offset` (precomputed physical ring page) | `FUN_808116b0(cred)` authid; `offset ≤ 0x3fff`; memattr cleared | gated; fixed 16 KiB ring |
| `gsched_is` | `gsched_is` (no jail node) | **ABSENT [X]** | `pmap_kextract(*(u64*)0x…global)` | `nprot == 1`; `offset == 0`; no cred test in `d_mmap` | absent; ioctl needs cap `0x2ab` |
| `hmd2_cmd` | `/dev/hmd2_cmd` 0666 | **mmap OK [X]** | `pmap_kextract(*global)`, 0x400 contigmalloc page | **offset ignored**, **nprot ignored**, no cred test | fixed device page; DoS/status only, closed 2026-12-04 |
| `hmd_dist` | `/dev/hmd_dist` 0666 | **mmap OK [X]** | `pmap_kextract(*global)` fixed page | **offset ignored**, no cred test | fixed device page |
| `luke` (`camera`) | `/dev/camera` 0666 | **mmap OK [X]** | `pmap_kextract(DAT_82ac77b8 + offset)`; base = 32 MiB `0x2000000` allocation made at init | `(nprot & ~0x10) == 1` (read / `0x11`); `offset < 0x1ff0001`; buffer is `0x2000000` | bounded read-only device window |
| `playgo_emu_params` | absent | **ABSENT [X]** | per-object buffer `pmap_kextract(base+offset)` | object lookup + cap gate; `offset` bounded by `roundsize` | absent |
| `ttydev` / `ttyconsdev` | `ttydev` absent; `console` 0600 root | **no** | forwards `tty->t_devsw->d_mmap` with CFI bitmap check (`cmp rax,0xd`) | inherited from serial/console switch | unreachable |
| `dead` | no node | — | — | `mov eax,0x13; ret` (ENXIO) | inert |

No entry is category (c) (missing bound → arbitrary physical page index) and none
maps a kernel VA table.

---

## 3. The new `d_mmap_single` (`+0x78`) table

### 3.1 `dmem` — the interesting one, but denied

`/dev/dmem0..2` (0777) open is confirmed **[X]** (probe215/218). The cdevsw is
`0xffffffff81cf7850`; `+0x78 = 0xffffffff805db140`:

```
805db175  call 808114f0          ; deny flag A
805db185  call 80811530          ; deny flag B
805db195  call 80811260          ; WebContent authid deny-list
805db19a  test eax,eax
805db19c  je   805db1c0          ; allowed
805db19e  lea  rdi,"[KERNEL] WARNING: nonsecure WebCore process can't map DMEM."
805db1ac  mov  eax,1             ; EPERM
```

`FUN_80811260` returns 1 for WebContent's authid (probe169 **[X]**). Therefore
`mmap(/dev/dmem0, …, MAP_SHARED, 0)` returns `1/EPERM` even though `open` and the
dmem ioctls succeed. `mmap_dmem` (628) and `batch_map` op0 use the same predicate.
If the gate passed, the handler looks up the per-unit dmem container
(`FUN_805db210`) and tail-jumps to the container mapper `0x805d9cb0`.

### 3.2 `dmem_cnt` — absent

`0x805d9cb0` is the dmem-container mapper (`OBJT_DEVICE` object, extent walk,
`size`/`nprot` sanity at `0x805d9ce1`: `cmp rdx,0x4001` + `test r8b,7`). The nodes
`/dev/dmem/cnt0..3` are **ABSENT [X]** from the jail devfs. Blocker: node
absence, not a check.

### 3.3 `hmd2_image` — reachable node, bounded fixed buffer (best remaining surface)

cdevsw `0xffffffff824386a8`, `d_name = "hmd2_image"`, `d_open = 0x808dc620 →
0x809afdf0`, `d_ioctl = 0x808dc670`, `d_mmap_single (+0x78) = 0x808dc750 →
0x809b1030`. Node listed by probe214 **[X]**; mode 0666 per the device table
**[H]**.

`d_mmap_single` bounds check (`0x809b103e`):

```
809b103e  mov  rax,[rsi]          ; *offset
809b1044  sub  rax,0x30c000
809b104a  setae dil               ; offset >= 0x30c000
809b104e  neg  rax                ; 0x30c000 - offset
809b1051  cmp  rdx,rax            ; rdx = size
809b1054  seta al                 ; size > 0x30c000-offset
809b1057  or   al,dil
809b105a  mov  eax,0x16 (EINVAL)
809b105f  jne  error
```

It then checks the driver state bytes at `0x83c113a0`/`0x83c113a1`, copies
`*(u64*)0x83c11398` (the image-buffer base) into a 0x10-byte handle
(`0x809b10c9..0x809b10da`), bumps the refcount at `0x83c113a4`, and calls
`cdev_pager_allocate(handle, OBJT_DEVICE=3, &ops, size, prot, foff, cred)` at
`0x8094c980`, returning the vm_object.

The buffer base is a **driver `malloc(0x30c000, M_WAITOK|M_ZERO)`**
(`0x809b0306: mov edi,0x30c000; call 0x80b9eee0` → `malloc`; store at
`0x809b0310`), allocated by the init ioctl `0x2000bf85` (`0x809b0180` →
`0x809b0210(1)`). It is *not* user-supplied.

The pager fault `0x809b1c20` (ops `0x82763af0+0=fault`) maps the page:

```
809b1c31  mov rcx,[rdi+0xe8]      ; object->handle
809b1c49  mov rdi,[rcx+8]         ; handle->base = 0x83c11398 snapshot
809b1c53  cmp rsi,0x30c000        ; fault offset
809b1c5a  setae dl                ; reject offset >= 3 MiB
809b1c65  add rdi,rsi
809b1c6b  call 80aecce0           ; pmap_kextract
809b1c70  r15 = [r14]             ; *mres
809b1d05  mov [r14],r15
```

Lifecycle is refcounted: `0x83c113a4` is incremented in `d_mmap_single`
(`0x809b10d4`) and decremented in the pager dtor `0x809b1d60`
(`0x809b1d82..0x809b1d90`), and the ioctl that frees the buffer
(`0x809b067c`) refuses while the count is non-zero. So no mmap/free UAF is
evident from the static code.

**Open gate** (`0x809afdf0`) is not the 80811260 list: it rejects only
`authid ∈ {0x480000000000101a, 0x…101b, 0x…101c}` (`0x80811410/30/50`), requires
`cap62 == 0`, `0x80cf25f0() == 0` (devkit/testkit hw-id test), and a
`proc+0x4af` bit. WebContent's authid is not in the 101a–c set and it lacks
cap62, so **open is plausibly allowed [H]**, but this was never probed.

**Verdict for `hmd2_image`:** category (a). A 3 MiB kernel `malloc` buffer is
mapped read/write, bounded to `[base, base+0x30c000)`, with a fixed base and a
refcount that blocks free-while-mapped. It is a meaningful new device-node
surface (the prior audits read only `+0x48` and missed it), but it is **not**
arbitrary physical/kernel memory.

---

## 4. Generic cdev mmap wrapper — what it actually validates

Device `mmap` goes `devfs_mmap_f 0x806a7e60` → `vm_mmap_cdev 0x80cdf0d0`.

`vm_mmap_cdev` (`0xffffffff80cdf0d0`) checks, in order:

```
80cdf0fc  test byte [dsw+6],0x10     ; D_MMAP_ANON
80cdf101  jne  anon                 ; zero offset/object, maxprot=0x3f3
80cdf107  movzx r11w,[maxprot]
80cdf110  not r11d
80cdf113  test dx,r11w
80cdf117  jne  EACCES (0xd)         ; requested prot outside maxprot
80cdf11d  mov r11d,[flags]
80cdf125  test r11b,2
80cdf129  jne  EINVAL (0x16)        ; MAP_PRIVATE/MAP_COPY
80cdf12f  or r11d,1                 ; force MAP_SHARED
80cdf16c  call qword [dsw+0x78]     ; d_mmap_single(cdev,&foff,size,&obj,nprot,...)
80cdf178  cmp eax,0x13 (ENODEV)
80cdf17b  jne  return error
80cdf199  call 80666400             ; vm_pager_allocate(OBJT_DEVICE=3,cdev,size,prot,foff,cred)
```

So the wrapper itself performs **no** check of `foff` or `size` against any
device-declared size; it only enforces open-mode `maxprot`, rejects private
mappings and forces shared. The actual foff/size handling is pushed into either
`d_mmap_single` or the device pager.

For the `d_mmap` fallback:

* `vm_pager_allocate` (`0x80666400`) indexes `pagertab[3]` (`0x81d03e00+0x18 =
  0x82446930`, `devicepagerops`) and calls `pgo_alloc = 0x8094c640`.
* `dev_pager_alloc → cdev_pager_allocate 0x8094c980` enforces only:

```
8094c9a0  cmp esi,0xc / cmp esi,3   ; must be OBJT_DEVICE (3) or 0xc
8094c9aa  mov rax,r9; shl rax,0x32
8094c9b1  jne fail                  ; foff & 0x3fff != 0  -> NULL
8094c9b3  add rcx,0x3fff            ; round_page(size)
8094c9c7  rbx = (foff>>14)+(round_page(size)>>14)
8094c9d5  cmp rbx,0x4000000000000
8094c9d8  ja  fail                  ; OBJ_MAX/wrap
8094c9da  r13 = [ops+8]
8094c9f7  call r13                  ; ctor(handle,size,prot,foff,cred,&color)
```

* For `devicepagerops`, the ctor is `old_dev_pager_ctor 0x8094d0d0`. It computes
  `npages = size >> 14` and **loops over every page**:

```
8094d111  shr r12,0xe              ; npages
8094d130  r15 = [dsw+0x48]         ; d_mmap
8094d142  cmp rax,0xd / ja CFI fail ; CFI bitmap check
8094d148  rdi=dev, rsi=off, rdx=&paddr, ecx=prot, r8=&memattr
8094d159  call r15                 ; d_mmap(dev, off, &paddr, prot, &memattr)
8094d15e  jne  EINVAL (0x16)
8094d163  add r14,0x4000           ; off += PAGE_SIZE
```

Thus for a `d_mmap` device the **whole** `[foff, foff+round_page(size))` range is
validated page-by-page at `mmap` time; any page the driver rejects aborts the
mapping. A driver that ignores `offset` (hmd2_cmd, hmd_dist) maps the same page
at every index; a driver that bounds `offset` (camera, gc, devstat) rejects an
over-long mapping before any PTE is installed. **There is no missing generic
foff/size check; the only possible miss would be inside a handler, and none was
found.**

The `d_mmap_single` path is bypassed from this per-page ctor check, which is why
`hmd2_image` needed its own `[0,0x30c000)` bound — and it has one.

---

## 5. PROVEN vs INFERRED

**PROVEN (instruction level, this image):**

1. `d_mmap` = `cdevsw+0x48`; `d_mmap_single` = `cdevsw+0x78`; `vm_mmap_cdev`
   calls `+0x78` (`0x80cdf16c`).
2. Only `dmem`, `dmem_cnt`, `hmd2_image`, `dead` have a real `+0x78`; the rest
   are patched with `0x808ec800` (ENODEV) by `make_dev` (`0x808ea263`).
3. `dmem` `d_mmap_single` is `0x805db140`, calls `808114f0`, `80811530`,
   `80811260`, prints the "nonsecure WebCore … DMEM" string and returns 1.
4. `hmd2_image` `d_mmap_single` is `0x809b1030`; bounds `offset < 0x30c000`,
   `size ≤ 0x30c000-offset`; base `0x83c11398`; fault `0x809b1c20` does
   `pmap_kextract(base+offset)`; buffer is `malloc(0x30c000)`.
5. `camera` `d_mmap 0x80cd6c80`: `(nprot & ~0x10)==1`, `offset < 0x1ff0001`,
   `pmap_kextract(DAT_82ac77b8+offset)`; base is a 32 MiB init allocation.
6. `hmd2_cmd 0x808dbd00` and `hmd_dist 0x80c17250` ignore offset/nprot and map a
   fixed `*global` page.
7. `gc 0x8092e740`: `FUN_808116b0(cred)`, `offset ≤ 0x3fff`, physical ring
   `[softc+0x41148]+0x4000+offset`.
8. `devstat 0x8087ecb0`: `nprot == 1`, statspage list walk, heap page.
9. `vm_mmap_cdev`/`cdev_pager_allocate`/`old_dev_pager_ctor` checks as quoted.

**INFERRED (not hardware-probed):**

* `/dev/hmd2_image` mode 0666 and open success for WebContent (node presence is
  **[X]**, gate values that are unmeasured: `0x80cf25f0`, `proc+0x4af`).
* The `hmd2_image` init ioctl sequence `0x2000bf85 → 0x809b0210 → malloc` is the
  only writer of `0x83c11398` that allocates; the other writers are frees.
* No hidden caller of the `d_mmap_single` handlers other than `vm_mmap_cdev`
  (the pointer is only reachable through `dev->si_devsw`).

---

## 6. Best candidate / next step

**Best candidate: none for arbitrary physical/kernel R/W.** The strongest
*reachable* mapping is `hmd2_image` (fixed 3 MiB kernel `malloc` buffer, bounded
and refcounted), and the strongest *denied* one is `dmem` (`d_mmap_single` at
`+0x78`, blocked by `FUN_80811260`).

**Safe oracle (zero-side-effect unless noted):**

1. `open("/dev/dmem0", O_RDONLY)`; then
   `mmap(NULL, 0x4000, PROT_READ, MAP_SHARED, fd, 0)`.
   Expect `-1`, `errno == 1 (EPERM)`. This proves the `+0x78`
   `d_mmap_single` path is live and that `80811260` blocks it. `open` already
   succeeded on hardware (probe215/218), so a `va > 0` here would be a real
   surprise and would reopen the dmem lane.
2. `open("/dev/hmd2_image", O_RDWR)`; if `>= 0`, `ioctl(fd, 0x2000bf85, 0)`
   (init; allocates the 3 MiB buffer, no user data), then
   `mmap(NULL, 0x4000, PROT_READ, MAP_SHARED, fd, 0)`, read 64 bytes.
   Expected: a valid VA with zero/image data; a readable 3 MiB kernel-buffer
   window. Do **not** write until the buffer lifetime/consumer is understood.

**Exact blockers per remaining device:** `devstat`, `dmem/cnt*`, `gsched_is`,
`playgo`, `ttydev` — node absent from the jail devfs (probe214). `gc` — open
`-1` on hardware. `dmem` — `FUN_80811260`. All other `+0x48` devices are bounded
or forward to a bounded handler.

**Residual:** a full audit of `hmd2_image`'s init/read ioctls is the only new
work this pass justifies; it would decide whether the 3 MiB buffer is ever
handed to the HMD2 hardware as a descriptor (device/DMA content injection), but
it cannot change the mapping bound.

---

## 7. Reproducibility

* cdevsw scan: 147 `D_VERSION_03` entries with valid `d_name` and text-or-NULL
  slots `+0x10..+0x78`; 11 non-NULL `+0x48`, 4 non-NULL `+0x78`.
* Thunks are `e9 rel32`; resolved target = thunk + 5 + rel32.
* All instruction quotes above were re-disassembled with Capstone 5 at the stated
  VAs; the linear-sweep RIP-relative scans covered `0x80800000–0x80a00000` and
  `0x80cc0000–0x80cf0000`.
* FreeBSD `stable/11` `sys/fs/devfs/devfs_vnops.c`, `sys/vm/device_pager.c` and
  `sys/vm/vm_pager.h` were fetched read-only to confirm the wrapper/ctor
  semantics; the 14.00 offsets above are from the image, not the source.
