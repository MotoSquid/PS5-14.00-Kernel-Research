# A53MM / A53IO / PFS lead — 14.00 audit and the Telegram `a53_kdump` primitive

**Subagent report, 2026-12-06. Static only.** No console was touched, no exploit
file was modified, nothing was committed/pushed/uploaded. Only this file was
written (analysis scratch was used under `research/scratch/` and removed).

Inputs read: `AGENT.md`, `PROGRESS.md`, `research/subagent_kernel_diff.md`,
`research/subagent_devices.md`, `research/subagent_device_gates.md`,
`research/subagent_uaf_vm_aio.md`, `research/subagent_hypervisor_vmcall.md`,
the Telegram files listed in the task, and the local payload
`dump/a53_kdump8-1360.elf` (the 13.60 build of the same tool family).
Targets: `dump/kernel_1400/kernel_1400.elf` (Sep 9, `J03984597`) and
`dump/kernel.elf` = `dump/kernel_1422.elf` (Oct 27, `J04018345`,
md5 `d68c45f39851741129afefe4bae15189`; the project calls it "14.20", the
Telegram notes call it "14.22" — same image).

Convention used throughout: kernel text VA base `0xffffffff80210000`;
`RVA = VA - 0xffffffff80210000`; **file offset = VA - 0xffffffff80210000 + 0x10000**
(verified: `0xffffffff80a32b40` → file `0x832b40` = `55 48 89 e5 41 56 53 48 8d 15 40 27`).
Oct-27 image has the **identical 3-LOAD layout** (`readelf -l`), so the same
formula applies.

---

## 0. Short verdict

1. **The kdump/fpkgfix tool's demonstrated primitive is a generic kernel
   R/W, delivered by the privileged payload-loader context (`payload.elf` via
   `elfldr`), not an A53MM/A53IO/PFS bug.** The payload binary
   `a53_kdump8-1360.elf` is a ps5-payload-dev userland payload whose `main` and
   `dump_range` read kernel memory exclusively through `kernel_copyout`
   (`0x2ec0`), and whose log values (`dmap`, `allproc`, `cr3`, `vmspace`) are
   kernel reads. The logs contain **no** a53mm/a53io/pfs call.
2. The same binary *also* carries an A53/MP4-dump DMA library
   (`a53_context_init`, `a53_read/write`, `a53_single_cmd_exchange`,
   `a53_get_msgbuf`, `a53_address_translation`, `iommu_write8`,
   `a53mm_give_direct_mem_to_mapper`) that opens **`/dev/mp4/dump`** and patches
   its own `ucred+0x58` authid to **`0x4800000000000007`** to do so. In this
   build those functions are **not called from `main`**; they are library/debug
   code. PFS is not present in the payload at all.
3. **The A53MM device is not a WebContent entry point on 14.00.**
   `a53mm_open 0x80a32b40` only *finds* a pre-existing context by pid and
   returns `EAGAIN (0x10)` otherwise; it never creates one. The only context
   insert (`0x80a2eb10`) has **no direct caller and no in-image function
   pointer/thunk reference**, so it is reached only by an out-of-image module
   method — not by any syscall/ioctl. Only three of 735 syscalls enter a53mm
   code (`virtual_query` 572, `virtual_query_all` 674, `mname` 588), and all
   three are read/name lookups that return `EINVAL`/`ENOENT` when no context
   exists.
4. **The A53MM/A53IO/MP4-dump code is instruction-identical between 14.00 and
   Oct-27 (normalised comparison), so there is no security-relevant delta
   there.** The nearest real deltas are the camera driver (+0x2590 code) and a
   94-byte mp4 helper; neither is the dump/a53 path.
5. **No hardware probe is justified.** Device `/dev/mp4/dump` — the tool's
   namesake device — is **absent from the WebContent jail devfs** (hardware
   probe214 dirents) and additionally requires an authid WebContent does not
   hold. `/dev/a53mm` is context-gated, `/dev/a53mmsys` is cap-62-gated,
   `/dev/a53io` is mode 0600 + authid-gated and not in the jail, and PFS verify
   code cannot be located in the kernel image.

---

## 1. Evidence from the logs (and from the binary that produced them)

### 1.1 What the three logs actually show

| Log line (quoted) | What it proves |
|---|---|
| `[*] my cr3=0x1cd19000 dmap=0xffffdab700000000` (`kdump4`), `[*] my dmap = 0xffff942900000000` (`kdump7`) | The process reads its own `vmspace`/`pmap` CR3 and the kernel direct-map base. These are kernel structures; a plain uid-1 userland process cannot read them. |
| `[*] kdata_base = 0xffffffff8be50000` / `0xffffffffd8b30000`; `[*] allproc value = 0xffff942d30a859e0`; `[*] the fingerprint @ allproc-32` | KASLR data-base and `allproc` are resolved from kernel memory. |
| `[PHASE 0] the mapping survey … mapped pages … 19760 of 32768 (the kernel is mostly VISIBLE in our tables)`; `the walk self-test: OK` | The tool walks page tables itself and reads the resulting physical pages. |
| `[PHASE 2] the PHYSMAP hunt via the dmap (the fwscan-proven read form)`; `region main 0x100000..0x608000000` | Physical-memory scan through the **direct map**. |
| `[walk] entry 0: pid=102 comm='payload.elf' … entry 27 (pid=59) SceShellCore`; `vmspace=… cr3=… dmap=…` | `allproc` walk and per-process VM resolution. The tool *is* `payload.elf`. |
| `[~] the target page NOT RESIDENT (the lazy SELF decrypt)`; `aborting (nothing written)` | A planned 2-byte write to SceShellCore (NP-DRM install-status) was abandoned because the VA was not resident. No write is demonstrated. |

There is **no** `/dev/a53mm`, `/dev/a53mmsys`, `/dev/mp4/dump`, PFS, IOCTL,
DMA or A53 command in any of the three logs. The naming is the group's project
prefix, not a logged operation.

### 1.2 The payload binary that generated the logs

`dump/a53_kdump8-1360.elf` (129,800 bytes) is the 13.60 build of the same
`a53_kdump` family, and it is **not a kernel** — it is a FreeBSD x86-64 PIE,
not stripped, `NEEDED libkernel_web.sprx, libSceLibcInternal.sprx,
libSceNet.sprx`, built from the ps5-payload-dev SDK (`crt.c`, `syscall.c`,
`kernel.c`, `rtld.c`, `payload_*`, `__kernel_init`, `kernel_copyin/out`).

Load-bearing symbols (from `readelf -sW`):

```
kernel_copyin 0x2ce0   kernel_copyout 0x2ec0
kernel_get_proc 0x3310 kernel_set_ucred_authid 0x3d00
kernel_get_ucred_authid 0x3c10
__kernel_init 0x20d0   KERNEL_ADDRESS_DMAP_BASE 0x18170
KERNEL_ADDRESS_ALLPROC 0x18180  KERNEL_OFFSET_VMSPACE_VM_PMAP 0x181c8
main 0x8de0  dump_range 0x9610
a53_context_init 0x9860  a53_read 0x9f80  a53_get_msgbuf 0xa990
a53_read_raw 0xa860      a53_address_translation 0xb930
a53_single_cmd_exchange 0xb1b0  a53_write 0xbe30
a53mm_give_direct_mem_to_mapper 0xce90  iommu_write8 0x8bf0
```

`main` calls exactly one worker (`dump_range 0x9610`) plus `printf` and
`kernel_copyout`. `dump_range` performs its reads with:

```
09716  mov  [rbp-0x70], rax
0971a  mov  rdx, r15
0971d  add  rdi, rax              ; kernel address = base + offset (dmap/PA)
09720  call 0x2ec0                ; kernel_copyout
```

`a53_context_init`, `a53_get_msgbuf`, `a53_read`, `a53_write`,
`a53_address_translation` and `a53mm_give_direct_mem_to_mapper` have **no
callers in `main`** (callgraph scan: only `a53_read/a53_write` are called from
the debug/probe helpers `0xc500`/`0xd233`, which themselves are not reached
from `main`). In other words: the binary's *used* primitive is loader kernel
R/W; its A53/MP4 DMA code is compiled-in but unwired.

### 1.3 The A53/MP4 library in that binary (for completeness)

If the A53 path *were* used, this is exactly what it does:

* `a53_single_cmd_exchange` (0xb1b0) at `0xb236` calls
  `kernel_get_ucred_authid(getpid())`, then at `0xb23c`
  `movabs rsi,0x4800000000000007` and `kernel_set_ucred_authid(pid, rsi)`;
  it then `open("/dev/mp4/dump", 0)` (`0xb26a`, string at vaddr 0x12aa0),
  registers the fd with `kqueue/kevent`, writes `0xffffffef` and `0x210` into
  two kernel msgbuf fields via `kernel_copyin`, and triggers
  `ioctl(fd, 0x8008410f, {len=8,…})` at `0xb35c`. It restores the authid
  afterwards at `0xb3c3`.
* `a53_address_translation` (0xb930) sends A53 opcode `0x01200011`.
  `a53_get_msgbuf` uses `0x01200111`; `a53_write` uses `0x01050020`.
* `a53mm_give_direct_mem_to_mapper` (0xce90) issues
  **`ioctl(fd, 0xc030ac02, …)`** (the a53mm `c030ac02` command). It is the
  only a53mm ioctl in the payload, and it is **uncalled** in this build.

So even the A53 library is a *privileged debug/DMA interface*, not a memory
corruption primitive: it first requires a kernel write (to patch its authid),
then a device that WebContent cannot see.

---

## 2. Correcting the Telegram notes: those "addresses" are `strings` offsets

`research/Telegram Dump/vulns_1422_2.md` lists:

```
a53io_trigger_completion_result: 14.22 @ 0x12a341b vs 13.60 @ 0x127f19b
pfs_verify:                      14.22 @ 0x137ef5a vs 13.60 @ 0x1358906
a53mm_privilege_mode_c1:         14.22 @ 0x12a3748 vs 13.60 @ 0x127f4c8
```

All three are **file offsets of rodata text**, not code addresses:

* `0x12a341b` is exactly the first byte of the C string
  `a53io_trigger_completion_result` in `dump/kernel.elf` (VA
  `0xffffffff814a341b`); the 14.00 string is `0x12a32db`
  (VA `0xffffffff814a32db`).
* `0x12a3748` is inside the string
  `W:/Build/J04018345/sys/mp4/x86/kernel/modules/a53mm/a53mm_privilege_mode.c:937`
  (string starts at `0x12a3714`). The label `_c1` is a context-window number.
* `0x137ef5a` is 3 bytes into `devpfs_verify_size` (which starts at
  `0x137ef57`) — literally the substring `pfs_verify_size`, which is where the
  label `pfs_verify` came from.

The note's `delta 0x24280` and `ctx_identical=True` are therefore *string-table*
deltas/window comparisons. They are not evidence of a vulnerability and their
offsets cannot be used as function RVAs. The real 14.00 counterparts must be
found by source-file anchoring:

| Telegram label | Oct-27 (14.22) string | 14.00 string | 14.00 code that references it |
|---|---|---|---|
| `a53io_trigger_completion_result` | file `0x12a341b` | file `0x12a32db` | `0xffffffff807b7830` (file `0x5b7830`), a53io completion path; Oct `0x807b7fc0` |
| `a53mm_privilege_mode_c1` (`…c:937`) | file `0x12a3748` (str `0x12a3714`) | file `0x139d812` (str `0x139d812`) | `0xffffffff8082ed20` (file `0x632d20`), a privilege-mode path that calls `0x80a2d910`; Oct `0x8082fd30` |
| `pfs_verify` | file `0x137ef5a` | file `0x137e1fb` | **no xref**; see §3.8 |

The `hypervisor_14.22.elf` file is a 0x73000-byte x86-64 blob (1 LOAD, base 0),
i.e. the **14.22 post-fix hypervisor, not the 14.00 target**. Its strings show
NPTXO/TMR enforcement and “Userland NPT XO for SDK 14.00 never use RW
sequence”; it was inspected only to confirm provenance, and none of its
contents is used as 14.00 evidence.

---

## 3. 14.00 code audit

### 3.1 `/dev/a53mm` cdevsw: no mmap, no read/write

cdevsw `0xffffffff82780ca0`, `d_name = "a53mm"`, `D_VERSION_03`:

| slot | value | target |
|---|---|---|
| `d_open` (+0x10) | `0xffffffff80474f58` | `jmp 0xffffffff80a32b40` |
| `d_close` (+0x20) | `0xffffffff80474f60` | `0xffffffff80a32c20` (`xor eax,eax; ret`) |
| `d_ioctl` (+0x38) | `0xffffffff80474028` | `jmp 0xffffffff80a32c30` |
| `d_mmap` (+0x48) | `0` | — |
| `d_read`/`d_write`/`d_poll` | `0` | — |

There is **no a53mm mmap**. The task's "a53mm_open/ioctl/mmap" is therefore
open/ioctl only.

`/dev/a53mmsys` cdevsw `0xffffffff82780d80`: `d_open → 0x80a33ea0`,
`d_ioctl → 0x80a33ee0`, `d_mmap = 0`.

### 3.2 `a53mm_open` (`0x80a32b40`, RVA `0x822b40`, file `0x832b40`, 217 bytes)

It is a pure list lookup, with **no cred/authid/cap test**:

```
80a32b6c  mov rax, gs:[0]           ; curthread
80a32b75  mov rax, [rax+8]          ; td_proc
80a32b79  mov r14d, [rax+0xbc]      ; pid
...
80a32bc8  48 8d 05 69 58 28 03     lea rax,[rip+0x3285869]   ; global ctx list = 0xffffffff83cb8438
80a32bd0  48 8b 00                 mov rax,[rax]
80a32bd8  48 8b 48 08              mov rcx,[rax+8]           ; ctx->proc
80a32bdc  44 39 b1 bc 00 00 00     cmp [rcx+0xbc], r14d      ; proc->p_pid == pid ?
80a32be3  75 eb                    jne 0x80a32bd0
...
80a32bfc  bb 10 00 00 00           mov ebx, 0x10             ; EAGAIN
```

The "found" path returns 0; the "not found" path sets `ebx = 0x10` and returns
it. It never inserts, allocates, or asks any module to create a context.
Therefore a process with no context cannot open the device, and opening it does
not create one.

### 3.3 `a53mm_ioctl` (`0x80a32c30`, RVA `0x822c30`, file `0x832c30`, 4635 bytes)

The handler reads no cred/authid/cap at entry; it dispatches on `com`
(second argument) using `_IOC` type `0xac`. The complete valid command set is:

```
0xc030ac02 0xc030ac03                      (size 0x30, nums 2/3)
0xc038ac06 0xc038ac14                      (size 0x38, nums 6/0x14)
0xc070ac05                                 (size 0x70, num 5)
0xc010ac0a                                 (size 0x10, num 0x0a)
0xc018ac07 0x09 0x0b 0x0e 0x0f 0x10 0x12 0x15   (size 0x18)
0xc004ac01 0x08 0x0c 0x0d 0x11 0x13             (size 0x04)
```

(`0xc038ac05` is *not* handled; it falls through to `EINVAL`.) Every valid
branch reaches at least one of these four gate families:

* **model predicate** `0x80cf25f0` (examples: `0xc018ac07`, `0xc070ac05`,
  `0xc010ac0a`, `0xc004ac08`, `0xc004ac0c`), or
* **context lookup** `0x80a2d810`, directly (`0xc038ac06` @ `0x80a32f52`,
  `0xc038ac14` @ `0x80a32e66`, `0xc004ac0d/11/13`) or via a helper that calls it
  — `a53mm_command 0x80a18020/0x80a18410/0x80a191a0` (`0xc030ac02/03`),
  `a53mm_control 0x8090ad80` (`0xc018ac0b`), or privilege-mode
  `0x8082f630/0x8082ff90` (`0xc018ac0e/15`), or
* **feature bitmap** `0x80cf2190` plus page-table (`0xc018ac12`), or
* **page-table helpers** `0x80cda670/0x80cdaee0/0x80cdaa80/0x80cdac30/
  0x80cdbc30` (e.g. `0xc018ac07 → 0x80cdaee0`, `0xc070ac05 → 0x80cdbc30`,
  `0xc010ac0a → 0x80cda670`).

Two exact gate sequences:

```
; SKU / model predicate (0xc070ac05, 0xc018ac07, 0xc010ac0a, 0xc004ac08/0c …)
80a32c9c  e8 4f f9 2b 00        call 0xffffffff80cf25f0
80a32ca1  85 c0                 test eax,eax
80a32ca3  0f 84 0a 0a 00 00     je   0xffffffff80a336b3
...
80a336b3  b8 01 00 00 00        mov  eax,1                  ; EPERM
```

```
; feature bitmap (0xc018ac12)
80a332c6  bf a0 00 00 00        mov  edi,0xa0
80a332cb  e8 c0 ee 2b 00        call 0xffffffff80cf2190      ; 1 = bit clear
80a332d2  b8 01 00 00 00        mov  eax,1
80a332d9  0f 84 c2 0a 00 00     je   0xffffffff80a33da1      ; bit set -> EPERM
80a332e1  e8 aa ee 2b 00        call 0xffffffff80cf2190      ; bit 0
```

`0x80cf25f0` is a **hardware-model/manufacturing-record predicate**, not a
credential check. It copies 16 bytes from `0xffffffff81c94068` and tests the
16-bit field at `+4` against `0xa302`/`0x8202` (`0x807eaee0`),
`0x8102`/`0xa202` (`0x807eae00`) and `0xa902` (`0x807eb200`), then combines a
global bit. (`0x807eae00` bytes: `0f b7 4d dc 66 81 f9 02 81 0f 94 c0 66 81
f9 02 a2 0f 94 c1 08 c8`.)

Whatever its polarity on retail, it is fixed by hardware and cannot be
influenced by WebContent.

### 3.4 The a53mm context registry and creation

Two proc-keyed lists exist in BSS:

* `0xffffffff83cb8438` — used by `a53mm_open`/`a53mm_find_ctx`.
* `0xffffffff83cb8be0` — used by the privilege-mode lookup `0x80830a80`.

Both nodes have the same shape: `+0 = next`, `+8 = struct proc *`, and the match
is `[[node+8]+0xbc] == pid`. `0xffffffff83cb8638` is a global owner/state word
(compared with pids and `-1` in many places); `0xffffffff83cb8340` is the
associated lock.

**`a53mm_find_ctx` (`0x80a2d810`, RVA `0x81d810`, file `0x82d810`)**:

```
80a2d864  48 8d 05 cd ab 28 03   lea  rax,[rip+0x328abcd]  ; list 0xffffffff83cb8438
80a2d870  48 8b 00               mov  rax,[rax]
80a2d878  48 8b 48 08            mov  rcx,[rax+8]
80a2d87c  39 99 bc 00 00 00      cmp  [rcx+0xbc], ebx
```

**The only insert** is in `a53mm_context_create` (`0x80a2eb10`, RVA `0x81eb10`,
file `0x82eb10`):

```
80a2eb6c  bf f0 a5 00 00         mov  edi,0xa5f0          ; ctx size 0xa5f0
80a2eb76  e8 45 29 40 00         call 0xffffffff80e314c0  ; malloc
80a2ebeb  4d 89 67 08            mov  [r15+8], r12        ; ctx->proc
80a2eed5  48 8b 05 5c 95 28 03   mov  rax,[rip+0x328955c] ; old list head
80a2eedc  4c 89 3d 44 95 28 03   …
80a2eeed  4c 89 3d 44 95 28 03   mov  [rip+0x3289544], r15 ; list head = ctx
80a2eefb  49 89 07               mov  [r15], rax          ; ctx->next = old head
80a2eefe  41 ff 87 40 31 00 00   inc  dword [r15+0x3140]  ; refcount
```

Its eligibility preconditions are: `proc != NULL`, `[proc+0x578] != NULL`,
`[proc+0x464] & 1`, `[proc+0x578]+0x118 ∈ {0, 0x10300}` via `0x80c05e30`, and
`0x80cd88a0([proc+0x578]) != 0` (an app-parameter / app-category lookup). In
other words: a context is created for an *application whose app-parameter block
matches an A53/MP4-enabled category*, by an external (module) caller.

The crucial reachability fact: **`0x80a2eb10` has no direct caller and no
in-image reference.**

* direct `e8/e9` scan of the whole text: the only reference is the CFI thunk
  `0xffffffff8046f430`:

  ```
  8046f430  e9 db f6 5b 00     jmp 0xffffffff80a2eb10
  8046f435  cc
  ```

* the thunk itself has **no** `e8/e9` caller;
* the 8-byte absolute VA, the 32-bit low half, and the self-relative value of
  either address do **not** occur anywhere in the file;
* the image's `.rela.dyn` (70,052 `R_X86_64_RELATIVE` entries) contains **no**
  relocation with addend `0xffffffff8046f430` or `0xffffffff80a2eb10`.

So the only in-image route to context creation is the CFI thunk
`0x8046f430`, and that thunk is itself unreferenced: creation can only come
from an out-of-image module method, not from any syscall or ioctl. (This is
consistent with `a53mm_open` returning `EAGAIN` on a process with no context,
and with the earlier `/dev` audits.)

Creation channels checked explicitly:

* **app mount:** `begin_app_mount` (706, `0x80c06600`) and `end_app_mount`
  (707, `0x80c0a460`) are not in the set of syscalls that reach a53mm (the
  all-handler scan above), and neither the create function nor its thunk is
  referenced anywhere in the image.
* **GPU/AGC:** `/dev/gc` is authid-gated (`0x4800000000000003`,
  `0x480100000000002c` / `0x4800000000000009`) and no gc function references
  `0x80a2eb10` or `0x8046f430` (no direct call, no pointer, no relocation
  anywhere in the file).
* **`virtual_query` 572 / `virtual_query_all` 674:** only look up an existing
  context/privilege list entry; they never insert.
* **`a53mm_command`:** reachable only from the a53mm ioctl, and its bodies call
  `find_ctx 0x80a2d810`; they never call the insert.
* **module load:** no syscall handler reaches a53mm; the only context creator
  is the out-of-image module method above.

Teardown: `0x80a2d910` unlinks a context by pid; `0x8082f470` is a
GC that destroys dormant contexts. Destroy does not create, and does not clear
`0x83cb8638` (only module unload `0x80a2e270` writes `-1` there).

### 3.5 `a53mmsys`: cap-62 only

`a53mmsys_open` (`0x80a33ea0`, RVA `0x823ea0`, file `0x833ea0`, 36 bytes):

```
80a33ea4  65 48 8b 04 25 00 00 00 00  mov rax, gs:[0]
80a33ead  48 8b b8 40 01 00 00        mov rdi,[rax+0x140]        ; td_ucred
80a33eb4  e8 67 d0 dd ff              call 0xffffffff80810f20    ; cap62
80a33ebb  85 c0                       test eax,eax
80a33ebd  0f 94 c1                    sete cl
80a33ec0  89 c8                       mov eax,ecx                ; 1 if cap62 clear -> EPERM
```

`0x80810f20` is `(cred[0x60] >> 62) & 1` (bytes `48 8b 47 60 48 c1 e8 3e 83 e0
01`). `a53mmsys_ioctl` (`0x80a33ee0`, 2506 bytes) repeats the same cap-62 test
at entry and then dispatches `_IOC` type `0xb5` commands
(`0xc018b507`, `0xc020b509`, `0xc028b504`, `0xc020b50a`, `0xc028b502`,
`0xc010b50a`, `0xc004b50c`, `0xc008b509`, `0xc010b504`, `0xc018b508`,
`0xc020b501/506`, `0xc010b50b`, `0xc018b506/507`, `0xc028b505`,
`0xc070b503`), mostly driving `a53mm_control 0x8090ad80/0x8090aec0`. Since
cap-62 is clear for WebContent (the project's `fork`/mp3/dmem evidence), all of
this is blocked.

### 3.6 a53mm page-table code is reachable *only* as a read-only query

A scan of all 735 syscall handlers for direct calls/tail-jumps into the a53mm
module (`a53mm.c`, `a53mm_command`, `a53mm_control`, `a53mm_util`,
`a53mm_debug`, `a53mm_error_handling`, `a53mm_page_migration`,
`a53mm_privilege_mode`, `a53mm_page_table`, `a53mm_va_range_naming`) yields
exactly three:

| syscall | # | handler | what it does |
|---|---|---|---|
| `virtual_query` | 572 | `0x80ce01a0` | `call 0x80cdac30(pid)` at `0x80ce06d5` |
| `virtual_query_all` | 674 | `0x80ce0ed0` | `call 0x80cdac30(pid)` at `0x80ce10cd` |
| `mname` | 588 | `0x80ce1b40` | `call 0x80a2e060(proc,va,len,name)` |

`0x80cdac30` (RVA `0xacac30`, file `0xadac30`, 181 bytes) is:

```
80cdac3b  39 3d f7 d9 fd 02     cmp  [0xffffffff83cb8638],edi   ; global owner pid?
80cdac41  75 7f                 jne  0x80cdacc2                 ; not owner -> priv list
...
80cdac46  e8 c5 2b d5 ff        call 0xffffffff80a2d810         ; find ctx
...
80cdacc2  e8 b9 5d b5 ff        call 0xffffffff80830a80         ; privilege-mode list lookup
80cdacc7  48 85 c0              test rax,rax
80cdacca  74 09                 je   0x80cdacd5
80cdacd5  bb 16 00 00 00        mov  ebx,0x16                   ; EINVAL
```

For a WebContent pid (not the global owner, not in the privilege list),
`virtual_query`/`virtual_query_all` take the `EINVAL` path and ignore the result
(the syscall does not use `rax`). `0x80cdbab0` (the deeper page-table query)
additionally requires the address to be in the A53 VA window
(`(va >> 0x28) - 0xfffff1 < 0xfffff9`) and a context; otherwise `0x16`.

`mname`'s `0x80a2e060` walks the same list by pid and returns `0xd` (ENOENT) at
`0x80a2e1d0` when absent. So the only WebContent-reachable a53mm code is a
lookup that cannot create a context and cannot map memory.

### 3.7 The tool's actual device: `/dev/mp4/dump`

For completeness (because the payload names it), the 14.00 device is:

* node created at `0x80e4e0b1` (RVA `0xc3e0b1`, file `0xc4e0b1`):
  `lea rax,"mp4/dump"` (`48 8d 05 ce a0 67 00`), `mov dword [rsp],0x1b6`
  (mode `0666`, `c7 04 24 b6 01 00 00`), `call make_dev_credf`
  (`e8 0a c6 a9 ff`), cdevsw `0xffffffff82e3e8e0` (`mp4_dump_for_syscore`).
  A sibling `mp4/dump_for_decid` (mode 0666) is created at the same site.
* `d_open` of syscore = `0x80e5b4a0` (RVA `0xc4b4a0`, file `0xc5b4a0`):

  ```
  80e5b4b1  mov rdi,[rcx+0x140]        ; td_ucred
  80e5b4b8  e8 e3 5b 9b ff           call 0xffffffff808110a0
  ```
  and `0x808110a0` (file `0x6110a0`) is
  `movabs rcx,0x4800000000000007; cmp [rdi+0x58],rcx; sete al` — the
  **syscore authid**.
* `d_open` of decid = `0x80e5ba30` (file `0xc5ba30`): `call 0x80811010`
  (`movabs rcx,0x4800000000010003; cmp [rdi+0x58],rcx`), then a
  devkit/testkit chain (`0x807eae00`, `0x807eb190`, `0x807eb200`,
  `0x80d2d230/0x80d2d1e0/0x80d2d1c0`, feature `0x80cf2190(0x7d)`).
* `d_ioctl` = `0x80e5b5c0` (syscore) / `0x80e5bbc0` (decid), `_IOC` type
  `0x41`. The payload's trigger `0x8008410f` maps to `0x80e5b823`:
  `cmp dword [data],8` (`41 83 3f 08`) else `EINVAL`; then
  `call 0x80e4ac90(dev)` and returns `*out = -1`.

Hardware evidence (probe214, `host.log:41908`) shows the WebContent jail
`/dev` dirents contain **`a53mm` and `a53mmsys` but not `mp4` or
`mp4/dump`** (81 entries). So the node the kdump library would use is not even
visible in WebContent's devfs view, and its open gate would still reject
WebContent's authid (`0x4800000010000004..13` or `0x4800000000001010`, per
probe169).

### 3.8 `a53io` and `pfs_verify`

* **a53io** is a real A53/NVMe/flash driver **and a real cdev**, not just
  internal code: cdevsw `0xffffffff81d278b0`, `d_name = "a53io"`,
  `d_open → 0x807c4560` (a no-op `xor eax,eax; ret`), `d_close → 0x807c4570`
  (same), `d_ioctl → 0x807c4580`, no `d_mmap`/read/write. The node is created by
  `make_dev` at `0x807c069d` with name `"a53io"` and mode `0x180` = **0600**
  (`r8d=0x180`, `r9="a53io"`). Its ioctl has authid gates:
  `0x80811060` accepts `{0x4800000000000022, 0x480000000000002e,
  0x480000000000101f}`, `0x80811030` accepts
  `{0x4800000000000021, 0x480000000000002d}`, `0x80810f80` accepts any
  `0x4801…` authid, and `0x80811800` accepts `0x4800100000000001`. The Telegram
  string at `0x12a32db` is referenced by `0x807b7830` (a 1834-byte
  completion/processing function). The node is **not in the jail dirents** and
  is 0600, so it is not a WebContent surface either.
* **PFS/devpfs**: the kernel image contains 304 `devpfs`-related strings, and a
  few APR/devpfs dump helpers exist (`apr_dump_dump_devpfs_info
  0x8084c970`, `dump_devpfs_info` refs at `0x8085a220/0x8085a820/0x8085aef0`),
  reached via CFI thunks (`0x804712d0`, `0x804754d0`) — i.e. a kobj/APR dump
  method. But **`devpfs_verify_size` (file `0x137e1fb`) and the 134
  `"failed to dump: …"` descriptor strings have no RIP-relative xref and no
  absolute pointer in the image.** The code that consumes that descriptor table
  is therefore not present in `kernel_1400.elf` (or is referenced through an
  out-of-image table). A 14.00-vs-Oct delta for `pfs_verify` cannot be derived
  from these dumps; the Telegram "pfs_verify" is a string-window label.
  There is no PFS symbol, string or ioctl in the payload.

---

## 4. 14.00 vs Oct-27 deltas (normalised instruction comparison)

Method: disassemble each function with Capstone 5.0.7; normalise `call/jmp/jcc`
targets to `T`, RIP-relative displacements to `A`, and immediates `≥ 0x10000`
to `A`; compare sequences; pair functions by `(entry+delta, identical size)`.
The eight tested a53mm regions all map at a **constant delta** with 100% of
entries/sizes matching.

**Caveat:** the normaliser masks immediates `≥ 0x10000`, so a changed 64-bit
constant would not be caught by this pass alone. The load-bearing 64-bit
constants were byte-checked in both images: the authids
`0x4800000000000007`, `0x4800000000010003`, `0x4800000000000022/2e`,
`0x4800100000000001`, and the `0xff0f000000000000` mask (and the page-table
shifts/masks `0x1ffffffe00000`, `>>7`, `<<0x15`) are identical.

| region (14.00) | delta | Oct-27 | result |
|---|---:|---|---|
| `a53mm.c` `0x80a2ced0–0x80a37000` | +0xd90 | `0x80a2dc60–…` | all identical |
| `a53mm_command` `0x80a18020–0x80a19600` | +0xd90 | `0x80a18db0–…` | all identical |
| `a53mm_control` `0x8090a840–0x8090b000` | +0x12b0 | `0x8090baf0–…` | all identical |
| `a53mm_util/error/debug` `0x809baac0–0x809e2e00` | +0x1a00 | `0x809bc4c0–…` | all identical |
| `a53mm_page_migration` `0x8073c2b0–0x8073c800` | +0x660 | `0x8073c910–…` | all identical |
| `a53mm_va_range_naming` `0x8079cf00–0x8079e000` | +0x790 | `0x8079d690–…` | all identical |
| `a53mm_privilege_mode` `0x8082df50–0x808354c0` | +0x1010 | `0x8082ef60–…` | all identical |
| `a53mm_page_table` `0x80cd7e70–0x80cde300` | +0x2590 | `0x80cda400–…` | all identical |
| a53io driver + completion `0x807b0000–0x807d0000` | +0x790 | `0x807b0790–…` | all identical (incl. `d_open 0x807c4560`, `d_ioctl 0x807c4580`) |
| `/dev/mp4/dump` fs ops `0x80e5b4a0/0x80e5b5c0/0x80e5ba30/0x80e5bb70/0x80e5bbc0` | +0x3710 | `0x80e5ebb0/0x80e5ecd0/…` | all identical (only 1 of 122 mp4 functions differs: `0x80e5f210`, 94 B, not the dump path) |
| cred/authid helpers `0x80810000–0x80812000` (incl. `0x808110a0`, `0x80811010`) | +0x760 | `0x80810760–…` | all identical |

Example of the "identical modulo relocation" shape (`a53mm_open`):

```
14.00 file 0x832b40: 55 48 89 e5 41 56 53 48 8d 15 40 27 ba 00 …
Oct   file 0x8338d0: 55 48 89 e5 41 56 53 48 8d 15 53 2e ba 00 …
```

Only the string displacement moved (rodata shift). The nearest genuinely new
code is the **camera driver** inserted before a53mm_page_table
(`cameraSetMirror`/`camera_resume`, +0x2590 bytes) — unrelated.

**Conclusion: there is no 14.00-vs-Oct-27 security delta in a53mm, the
a53mm page-table/privilege-mode code, the a53io completion path, the MP4 dump
device, or the authid gates.** The 14.22 `vulns_1422_2.md` deltas are against
**13.60**, and are string offsets, not code.

---

## 5. Reachability from WebContent (uid 1, jail)

| candidate | strength | WebContent reachable? | why |
|---|---|---|---|
| loader kernel R/W (`payload.elf`/`elfldr` `payload_args`, `kernel_copyin/out`, dmap/allproc) | arbitrary kernel R/W | **no** | Requires the elfldr/jailbreak loader and a kernel R/W primitive. WebContent has no `payload_args`, no kernel R/W. |
| `/dev/mp4/dump` A53/MP4 DMA + IOMMU (`a53_single_cmd_exchange`, `a53_read/write`, `iommu_write8`) | high (physical/DMA) | **no** | Node absent from jail devfs (probe214); open needs authid `0x4800000000000007` (syscore) or `0x4800000000010003` + devkit (decid). Tool patches its own authid only because it already has kernel R/W. |
| `/dev/a53mm` ioctl `0xc030ac02` mapper (DMEM/command) | high *if* mapped | **no** | Open needs a pre-existing context; no ctx-create path; the only insert is unreferenced in-image. |
| `/dev/a53mm` ioctl `0xc018ac07…` etc. (page-table ops) | medium | **no** | SKU/feature/context gates; fd unobtainable. |
| `/dev/a53mmsys` (type 0xb5) | unknown | **no** | cap-62 inverted gate; cap-62 is clear. |
| `virtual_query` 572 / `virtual_query_all` 674 / `mname` 588 → a53mm page-table/context code | **none** (read/name) | **yes, but inert** | `0x80cdac30` returns `EINVAL` for a non-owner/non-priv pid; `mname` returns `ENOENT`; no mapping/allocation. |
| a53io | high (NVMe/DMA) | **no** | `/dev/a53io` is mode 0600, absent from the jail dirents, and its ioctl authids are service ids (`0x4800000000000021/22/2d/2e`, `0x480000000000101f`, `0x4801…`, `0x4800100000000001`). |
| PFS/devpfs verify | unknown | **not auditable** | consumer code not in the image; no payload use. |

**Exact WebContent chains that do reach a53mm (and why they do not help):**

```
virtual_query(572):      0x80ce01a0
  → 0x80cdac30(pid) @ 0x80ce06d5
      cmp [0xffffffff83cb8638],pid  (global owner)
      if != : 0x80830a80(pid)  (privilege-mode list)
              NULL → EINVAL 0x16
  (return value ignored by virtual_query)

virtual_query_all(674):  0x80ce0ed0 → same call @ 0x80ce10cd

mname(588):              0x80ce1b40 → 0x80a2e060(proc,va,len,name)
      walk 0xffffffff83cb8438 by pid; absent → ENOENT 0xd @ 0x80a2e1d0
```

No syscall creates a context, and no syscall reaches the insert
`0x80a2eb10` or its thunk `0x8046f430`.

**Residual (hypothesis, not a primitive):** because context destruction does
not clear the global owner `0xffffffff83cb8638`, a *stale owner pid* could in
principle be recycled to a later process. If that happened, `virtual_query`'s
owner branch would call `0x80a2d810(pid)` and, on a missing context, compute
`rdi = rax + 0xa588 = 0xa588` and call `0x8079cb90` — a low-address kernel
dereference (panic/DoS). This requires a prior A53/MP4 app to have created a
context and its pid to be reused by the target process. It is a DoS
hypothesis, not a read/write primitive, and it is not proposed for a probe.

---

## 6. PROVEN vs INFERRED

**PROVEN (instruction-level in the local images/payload):**

1. `a53mm` cdevsw: `d_open 0x80a32b40`, `d_ioctl 0x80a32c30`, `d_mmap = 0`,
   no read/write/poll.
2. `a53mm_open` looks up the caller's pid in the global list and returns
   `EAGAIN (0x10)` if absent; it never creates a context and performs no
   cred/authid/cap check.
3. `a53mm_ioctl` command map and per-command gates (SKU predicate
   `0x80cf25f0`, context `0x80a2d810`, feature bitmap `0x80cf2190`,
   command/page-table routines which re-check the context).
4. The only context insert is `0x80a2eb10`; it has no direct caller, no
   in-image pointer, and no relocation addend. Its only in-image reference is
   the CFI thunk `0x8046f430`, and that thunk has no caller/pointer either, so
   the insert is not reachable from the image.
5. `a53mmsys` open/ioctl are cap-62-gated; `0x80810f20 = (cred[0x60]>>62)&1`.
6. Only syscalls 572, 674 and 588 enter a53mm code; all are read/name lookups
   that return `EINVAL`/`ENOENT` without a context; `virtual_query` also
   restricts to the A53 VA window.
7. `/dev/mp4/dump` node mode 0666, syscore open requires
   `authid == 0x4800000000000007`; decid open requires
   `authid == 0x4800000000010003` + devkit chain; ioctl `0x8008410f` requires
   an 8-byte argument and calls `0x80e4ac90`.
8. `a53_kdump8-1360.elf` is a ps5-payload-dev userland payload; its `main`
   uses `kernel_copyout` for all reads; the A53/MP4 library functions are not
   called from `main`; `a53mm_give_direct_mem_to_mapper` (ioctl `0xc030ac02`)
   is uncalled.
9. The A53/MP4 library patches its own authid to `0x4800000000000007` via
   `kernel_get/set_ucred_authid` before opening `/dev/mp4/dump`.
10. a53mm (all core files), the a53io driver (`0x807b0000–0x807d0000`),
    mp4_dump fs ops and the authid helpers are instruction-identical between
    14.00 and Oct-27.
11. The Telegram `vulns_1422_2.md` offsets are rodata string offsets (exact
    byte matches shown), not function RVAs.
12. probe214 hardware dirents show `a53mm`/`a53mmsys` in the jail, no `mp4`,
    no `a53io`.
13. `a53io` is a real cdev (`0xffffffff81d278b0`, mode 0600, no-op
    open/close, authid-gated ioctl `0x807c4580`); `mp4/dump` is a real cdev
    (`0xffffffff82e3e8e0`, mode 0666, authid-gated open `0x80e5b4a0`).

**INFERRED / UNVERIFIED:**

1. The exact way the loader installs the kernel R/W (`payload_args` syscall
   trampoline + `rw_pair`/`rw_pipe`; `__kernel_init` reads two fd pairs and two
   pointers and probes syscall 0x69). The *fact* of a loader-provided kernel
   R/W is solid; the ABI details are inferred from the SDK.
2. That the 14.22 `a53_kdump4/7`/`a53_fpkgfix` builds use the same code design
   as the 13.60 `a53_kdump8` binary. The logs match the design (dmap/allproc/
   cr3/SceShellCore), but only the 13.60 binary is local.
3. The precise semantics of the two kernel msgbuf fields (`0xffffffef`,
   `0x210`) the A53 library writes before `ioctl 0x8008410f`.
4. The polarity/meaning of the SKU predicate `0x80cf25f0` on a retail unit.
   (Irrelevant to reachability: it is not process-controlled, and the context
   gate closes the same commands anyway.)
5. Whether an A53/MP4 app context is ever created on a retail 14.00 boot (the
   creator is out-of-image). `a53mm_open`'s `EAGAIN` for WebContent is static;
   the earlier `/dev` note marked "no context" as `[H]`, but the absence of a
   create path makes it a strong inference.
6. The stale-owner-pid DoS hypothesis in §5.
7. The location of the PFS verify consumer (not present in `kernel_1400.elf`).

---

## 7. One probe, or closure

**No hardware probe is proposed.** There is no concrete WebContent-reachable
path: the only high-strength primitive in this area (`/dev/mp4/dump` A53/MP4
DMA) is (a) absent from the WebContent jail devfs (probe214), and (b) gated on
an authid that WebContent does not hold. The a53mm device is present but needs
a context that no reachable code creates. The query syscalls (572/674/588) are
inert without a context. PFS verify cannot be located.

**Closure reason, stated at the instruction level:** the a53mm context insert
`0x80a2eb10` is unreachable from the image (no caller, no pointer, no
relocation); `a53mm_open` only consumes that list; and every a53mm ioctl branch
requires either that list membership or the hardware-model predicate
`0x80cf25f0`. The A53/MP4-dump device the tool's library targets is a separate
mode-0666 node whose open handler compares `cred+0x58` against
`0x4800000000000007`/`0x4800000000010003`; the WebContent authid is
`0x4800000010000004..13`/`0x4800000000001010`, and the node is hidden by the
jail devfs.

**Next surface (record for the lead):** if we ever land an arbitrary kernel
write, `/dev/mp4/dump` is a force multiplier — but two conditions must both be
solved, not one:

1. **Authid:** write `ucred+0x58` = `0x4800000000000007` (syscore) or
   `0x4800000000010003` (decid). This is 8 bytes; the current EVFILT thunk
   `0x80472868` is only `mov dword [rdi], esi; ret`, so it would need two
   ordered 32-bit stores (low `0x00000007`/`0x00010003`, high `0x48000000`) or a
   wider primitive. (This corrects the older "one 8-byte write unlocks
   `/dev/mp4/dump`" note in `research/pivot_findings.md`.)
2. **Devfs visibility:** the node is *not in the jail devfs* (probe214), so the
   authid patch alone does not make `/dev/mp4/dump` openable from WebContent.
   One would additionally need to defeat the per-jail devfs hide ruleset (or
   invoke the cdevsw/driver from kernel context).

Do not spend a boot on a53mm/a53mmsys/a53io probes. The productive next step
for this lane is static only: if a wider kernel write is ever obtained,
re-evaluate whether the devfs ruleset can be changed or the `mp4_dump` cdevsw
can be called directly; until then, the A53 area is a **post-write escalation
surface**, not an entry primitive.

---

## Appendix A — key addresses

| item | 14.00 VA | RVA | file |
|---|---:|---:|---:|
| `a53mm_open` | `ffffffff80a32b40` | `0x822b40` | `0x832b40` |
| `a53mm_close` | `ffffffff80a32c20` | `0x822c20` | `0x832c20` |
| `a53mm_ioctl` | `ffffffff80a32c30` | `0x822c30` | `0x832c30` |
| `a53mm_find_ctx` | `ffffffff80a2d810` | `0x81d810` | `0x82d810` |
| `a53mm_destroy_ctx` | `ffffffff80a2d910` | `0x81d910` | `0x82d910` |
| `a53mm_create` | `ffffffff80a2eb10` | `0x81eb10` | `0x82eb10` |
| create thunk | `ffffffff8046f430` | `0x25f430` | `0x26f430` |
| `a53mm_command` dispatch | `ffffffff80a18020` | `0x808020` | `0x818020` |
| `a53mmsys_open` | `ffffffff80a33ea0` | `0x823ea0` | `0x833ea0` |
| `a53mmsys_ioctl` | `ffffffff80a33ee0` | `0x823ee0` | `0x833ee0` |
| cap62 | `ffffffff80810f20` | `0x600f20` | `0x610f20` |
| authid syscore | `ffffffff808110a0` | `0x6010a0` | `0x6110a0` |
| authid decid | `ffffffff80811010` | `0x601010` | `0x611010` |
| privilege-mode lookup | `ffffffff80830a80` | `0x620a80` | `0x630a80` |
| SKU predicate | `ffffffff80cf25f0` | `0xae25f0` | `0xaf25f0` |
| page-table `0x80cdac30` | `ffffffff80cdac30` | `0xacac30` | `0xadac30` |
| `virtual_query` | `ffffffff80ce01a0` | `0xad01a0` | `0xae01a0` |
| `virtual_query_all` | `ffffffff80ce0ed0` | `0xad0ed0` | `0xae0ed0` |
| `mname` | `ffffffff80ce1b40` | `0xad1b40` | `0xae1b40` |
| a53io completion | `ffffffff807b7830` | `0x5a7830` | `0x5b7830` |
| a53io open (no-op) | `ffffffff807c4560` | `0x5b4560` | `0x5c4560` |
| a53io ioctl | `ffffffff807c4580` | `0x5b4580` | `0x5c4580` |
| a53io make_dev | `ffffffff807c069d` | `0x5b069d` | `0x5c069d` |
| mp4 syscore open | `ffffffff80e5b4a0` | `0xc4b4a0` | `0xc5b4a0` |
| mp4 syscore ioctl | `ffffffff80e5b5c0` | `0xc4b5c0` | `0xc5b5c0` |
| mp4 decid open | `ffffffff80e5ba30` | `0xc4ba30` | `0xc5ba30` |
| `mp4/dump` make_dev | `ffffffff80e4e0b1` | `0xc3e0b1` | `0xc4e0b1` |

BSS globals: ctx list `0xffffffff83cb8438`, priv list `0xffffffff83cb8be0`,
owner/state `0xffffffff83cb8638`, lock `0xffffffff83cb8340`,
hardware model record `0xffffffff81c94068`, stack canary/guard
`0xffffffff83b5c310`.

## Appendix B — method / reproducibility

* Disassembly: Capstone 5.0.7 over the file slices
  (`VA - 0xffffffff80210000 + 0x10000`), functions from
  `dump/tmp_diff/funcs_1400.txt` / `funcs_oct.txt`.
* Xrefs: linear Capstone pass over every function, collecting RIP-relative
  operands; direct `e8/e9` scans; `.rela.dyn` parsed from
  `DYNAMIC (RELA = 0xffffffff80ef0030, RELASZ 1681248, RELAENT 24)`.
* Cross-build comparison: per-function normalised instruction sequences
  (`jcc/jmp/call` → `T`, RIP displacement → `A`, immediates ≥ 0x10000 → `A`),
  paired by constant address delta with identical entry/size. The a53mm module
  deltas are §4.
* Payload: `readelf -h/-s/-d/-r`, `objdump -s -j .rodata`, Capstone over
  `.text` (file `0x4000`, vaddr 0).
* The `hypervisor_14.22.elf` was only header/string-inspected; it is the
  **14.22 post-fix hypervisor** (x86-64, one 0x73000-byte LOAD, base 0), not the
  14.00 target. No conclusion in this report depends on it.
