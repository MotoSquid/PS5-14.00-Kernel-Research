# `/dev/gc` (AGC/GPU) command-surface audit — PS5 14.00 retail, WebContent jail

**Date:** 2026-12-02
**Target:** retail PS5 14.00 kernel `dump/kernel_1400/kernel_1400.elf`
(text base `0xffffffff80210000`, VA→file = `VA − 0xffffffff80210000 + 0x10000`;
seg2 `0xffffffff80ef0000` @ file `0xcf0000`, size `0xda5000`;
seg3 `0xffffffff81c95000` @ file `0x1a95000`, filesz `0x12dcc28`; everything above
`0xffffffff82f71c28` is BSS).
**Caller:** WebContent sandbox. Hardware ground truth (probe282/283): `open("/dev/gc",O_RDWR)`
succeeds, `ioctl(0x4004813e)` returns 0, `mmap(0,0x4000,PROT_READ|PROT_WRITE,MAP_SHARED,gc,0)`
succeeds at a user VA.

**Scope:** static, instruction-level. No hardware was touched in this pass, no existing file
was modified, nothing was committed or uploaded. Ghidra headless ran on a copy of the project
(`/tmp/opencode/ghproj_i`); scripts and raw decompiler output are in `/tmp/opencode/agent_i/`
(`decomp_out.txt`, `decomp_b..e.txt`, `range_out.txt`, `tables2.py`, `kdis.py`, `findrefs.py`).

**Confidence tags:** **[C]** confirmed at instruction level; **[X]** confirmed on hardware
(host.log probe282/283); **[H]** inference.

---

## 0. Executive summary (what changes vs. the earlier notes)

1. **The `d_mmap` window is not the PM4 ring.** It is `BAR_start + 0x4000`, a 16 KiB slice of a
   *PCI BAR* (the value captured at attach), mapped RW into the caller. This follows from
   `gc_init` storing its 2nd argument at `softc+0x41148` (`0x80928aa2`) and `gc_init` being
   called with the BAR resource start (`0x80682f..`: `FUN_80d47f70(res)`). The observed `0xff`
   fill is exactly what an unpopulated / un-powered BAR aperture reads back. The live PM4 rings
   are kernel buffers reached through `ctx+0x10`/`+0x18` and `softc+0x78`/`+0x88`, not this
   window. **[C]** for the code path, **[X]** for the 0xff content.
2. **Reachability is decided by two runtime values, and I can now pin both from the hardware
   result.** The dispatcher computes `ebx = FUN_808116b0(td->td_ucred)` once
   (`0x80924fb8..0x80924fc1`) and `ctx->gen = *(u32*)(ctx+0x36c)`. The successful `mmap`
   proves `808116b0(cred) == 0` (mmap returns `EPERM` when it is non-zero, `0x8092e767`), and the
   successful `0x4004813e` proves `(0xfffffff3 >> gen) & 1 == 0`, i.e. **gen ∈ {2,3}** (Navi).
   With `ebx = 0`, `gen ∈ {2,3}` the command set collapses to a much smaller live set than the
   52-command list suggests (§4). **[C]**
3. **Both "normal" submit commands are dead for us**: `0xc020810c` needs `gen ≤ 1`
   (`0x80926480`), `0xc018810a` needs `ebx == 1` (`0x80926456`). **The live submit is
   `0xc0108102`** → `0x80925951` → `FUN_80927270` → `gc_insert_indirect_buffer` with the
   caller's own vmid. **[C]**
4. **`gc_insert_indirect_buffer` (`0x80e22dc0`) does not validate the GPU address.** It accepts
   a user VA pointing at an array of 16-byte IB packets, checks only `dw0 ∈ {0xc0023300,
   0xc0023f00}` and `(*(u64*)(p+8) & 0xfffff00000000) != 0`, then forces `(vmid&0xf)<<56` and
   commits the packets into the PM4 ring. The IB address and the embedded size are
   attacker-chosen. **[C]** — this is the primitive that matters.
5. The GPU address space is the **process's own page table + a PASID** (`gbase_gvmsw_open`,
   `0x80bf9780`, allocates a vmid and stores it in `vmspace+0x1ec`; `pmap_kextract` on the same
   pmap resolves GPU VAs). So an unvalidated IB address is not automatically a physical-address
   primitive: the MMU still translates through our pagetable. The escalation question is
   therefore "can PM4 fetched from user memory program GPU state / reach vmid 0", not "can we
   name an arbitrary PA". **[C]** for the model, **[H]** for the escalation.
6. `0xc0848119` is the only handler that takes a **64-bit GPU address + size + control** from
   user memory and programs four consecutive GC registers (`0x20ad..0x20b0`), with the caller's
   vmid OR'd into the control word. The driver itself uses that register quad as a **GPU-written
   DMA report buffer** ("LOD report"). If the block treats the address as physical, this ioctl is
   a user-controlled GPU DMA write; it is the single best "GPU writes where I say" candidate.
   **[C]** for the register writes, **[H]** for physical-vs-translated.
7. No user pointer is ever dereferenced as a kernel pointer, no copyin/copyout length exceeds its
   buffer, in the live set. The classic bug classes (unchecked user pointer, integer overflow,
   heap overflow) are absent. The realistic paths are GPU-side (§7).

---

## 1. Device identity, lifecycle, and where the data structures live

### 1.1 cdevsw and entry points

| item | VA | evidence |
|---|---|---|
| `gc` cdevsw | `0xffffffff824454b0` | `FUN_809288b0` passes it to `make_dev` |
| `d_open` | `0xffffffff8092d0a0` | thunk target |
| `d_ioctl` | `0xffffffff8092e690` | thunk target |
| `d_mmap` | `0xffffffff8092e740` | thunk target |
| `make_dev` site | `0xffffffff809288f3` → `808ea5d0` | mode `r8d = 0x1b6` (0666) |
| softc | `0xffffffff83b809a0` | `0x80928904` stores cdev, `0x8092890e` stores `si_drv1` |

```
809288f3  call 0xffffffff808ea5d0        ; make_dev(&gc_cdevsw,0,0,0,0666,"gc")
80928904  mov  [0x83bc1da0], rax         ; g_gc_dev
8092890b  mov  rdi, r12                  ; r12 = 0xffffffff83b809a0
8092890e  mov  [rax+0xa8], r12           ; cdev->si_drv1 = &gc_softc
80928915  mov  qword [rax+0xb0], 0
80928920  call 0xffffffff80460c20        ; bzero(&gc_softc, 0x413e0)
```

`0xffffffff80460c20` is `bzero`, so **`struct gc_softc` is 0x413e0 bytes** of BSS. That is the
object `d_mmap` reaches as `*(u64*)(dev+0xa8)`. `[dev+0xa8]` = `si_drv1` is 0xa8 in this image.

### 1.2 Per-open context (`gc_ctx`, 0x620 bytes)

`gc_open` allocates it with `FUN_80e314c0(0x620, &M_…, 1)`, then the dispatcher
fetches it with `FUN_806a4690(&ctx)` (`0x80924fc3`). Fields used by the ioctl layer:

| off | meaning | evidence |
|---:|---|---|
| `+0x00` | GPU **vmid** (u32) | `*param_1` passed as vmid to `gc_insert_indirect_buffer` (`0x80927477`) |
| `+0x08` | `struct gc_softc *` | `*(u64*)(ctx+8)` used as softc everywhere |
| `+0x10` | gfx-pipe object (ring owner) | `plVar19[2] = DAT_83b80b80` in open; `ctx+0x10` used as ring in `0x809272a0`/`0x80927370` |
| `+0x18` | second pipe object | `plVar19[3] = DAT_83b80b90` |
| `+0x2c` | caller pid | `ctx[0xb]`, compared by `0x4004813e`/`FUN_80bf48f0` |
| `+0x30` | syscore flag | `plVar19[6] = FUN_80811030(cred)` |
| `+0x34` | `(808116b0==0)` | `plVar19+0x34 = (iVar7 == 0)` |
| `+0x168` | resource-slot object array | `FUN_80927cc0`/`FUN_80927850` |
| `+0x1b0..0x1bc` | saved CP ring regs | written by `0xc0848119` (`0x80926908..0x80926946`) |
| `+0x280,+0x288` | submit counters | `0x809273a8`, `0x809273af` |
| `+0x180` | GPU-VA-space PTE pointer (DMAP) | set by `0xc008811b` (`0x80925dde` branch) |
| `+0x2e8/+0x308/+0x318` | gc system-call-queue sx + state | `FUN_8053b350` (`target of LAB_809251e6`) |
| `+0x36c` | **GPU generation** (`gen`) | `*(u32*)(ctx+0x36c)`; `0x8092644a` |
| `+0x550` | "started" byte | `0x80888123` |
| `+0x5c0/+0x5c4/+0x5c8` | **per-proc** gc op state/refcnt | `enter_gc_driver` (on `proc`, not ctx) |

`enter_gc_driver` (`0x8092e7b0`) is the per-process serialisation point: `d_open` calls it with
oper=1, `d_ioctl` with oper=3 (`0x8092e6ac: mov edi,[rax+0xbc]; mov esi,3`). It manipulates
`proc+0x5c0` (0=idle,1=open,2=close,3=ioctl) and `proc+0x5c4` (refcount) and sleeps on
`DAT_83bc1c08`. **It is a lock, not a credential check.** `d_ioctl`'s epilogue
(`0x8092e6fc..0x8092e717`) decrements the refcount and wakes waiters. So a single process has
exactly one GC operation in flight; no cross-thread race window on `ctx`.

### 1.3 `d_ioctl` wrapper — exact ABI

```
8092e69a  mov  rax, [r8+8]        ; td->td_proc
8092e6ac  mov  edi, [rax+0xbc]    ; p_pid
8092e6b2  call 0x8092e7b0         ; enter_gc_driver(pid, 3)
8092e6c2  mov  rdi, r15           ; rdi = cmd
8092e6c5  mov  rsi, rbx           ; rsi = data   (kernel buffer from sys_ioctl)
8092e6c8  mov  rdx, r14           ; rdx = td
8092e6cb  call 0x80924f60         ; gc_ioctl_internal(cmd, data, td)
```
No credential test in the wrapper. `data` is the generic `sys_ioctl` buffer: `size<0x81` → 0x80-byte
stack scratch, `size≥0x81` → `malloc(size)`, zeroed for `_IOC_OUT`-only, `copyin` for `_IOC_IN`.
(`research/subagent_device_gates.md` §4.0 established this; I re-verified the two constants used
below: `0x80460eb0` = copyin(user→kern), `0x80460e00` = copyout(kern→user), both with the
`< 2^47` user-range check.)

Consequence used repeatedly below: **for an OUT-only command the kernel buffer is zeroed**, so any
field a handler *reads* from an OUT-only command is always 0.

### 1.4 `d_mmap` — what is actually mapped

```
8092e74b  mov  r12, rdi                    ; dev
8092e74e  mov  rax, gs:[0]                 ; curthread
8092e757  mov  rdi, [rax+0x140]            ; td_ucred
8092e767  call 0xffffffff808116b0          ; GC ring authid
8092e76c  mov  ecx, eax
8092e76e  mov  eax, 1                      ; EPERM
8092e773  test ecx, ecx
8092e775  jne  ret                         ; <- fails if 808116b0 != 0
8092e777  mov  eax, 0x16                   ; EINVAL
8092e77c  cmp  r15, 0x3fff                 ; offset
8092e783  ja   ret
8092e785  mov  rax, [r12+0xa8]             ; dev->si_drv1 = &gc_softc
8092e78d  mov  rax, [rax+0x41148]          ; softc->bar_pa
8092e794  lea  rax, [rax+r15+0x4000]       ; bar_pa + offset + 0x4000
8092e79c  mov  [r14], rax                  ; *paddr
8092e79f  xor  eax, eax
8092e7a1  mov  byte [rbx], 0               ; *memattr = 0
```

`softc+0x41148` is written **once**, at attach:

```
809288f3  call make_dev
...
80928a99  ...
80928aa2  mov  [0x83bc1ae8], r15          ; softc+0x41148 = arg2   (0x83bc1ae8 = 0x83b809a0+0x41148)
80928aa9  mov  [0x83bc1af0], r14          ; softc+0x41150 = arg3
80928ab0  mov  [0x83bc1af8], rbx          ; softc+0x41158 = arg4
```

and the attach call site is

```
80682f..  uVar14 = FUN_80d47f70(puVar10[0x29]);   // resource start (BAR2); reads *(u64*)(*res+0x40)
          puVar10[0x24] = uVar14;
          puVar10[0x25] = FUN_80d47fe0(res);      // resource size
          ...
          puVar10[0x27] = FUN_80afa390(start,size); // pmap_mapdev -> kernel VA
          ...
          FUN_809288b0(*dev, puVar10[0x24], puVar10[0x25], puVar10[0x27]);
```

The three values are then re-exported by `FUN_809298f0` (`0x809298f0`) as
`{out1 = softc+0x41158 (mapped VA), out2 = softc+0x41148 (bus/PA), 0x100, 0x80}`, which is
consistent with (mapped VA, physical start) of one BAR. `d_mmap` uses the second one as a
**physical address**, which is what the VM needs.

The *other* BAR (BAR5, `puVar10[6] = FUN_80afa390(...)`) is the one handed to
`FUN_80bf15d0`, which sets `DAT_83dea538` (the MMIO base used by every `FUN_80bf1e50/2cb0`
register access) and immediately reads `*(u32*)(base+0xa600)` "FB_LOCATION" and
`*(u32*)(base+0xa5ac)` "FB_OFFSET". So:

* **register accessor**: `FUN_80bf1e50(reg)` = `((u32 *)BAR5)[reg]`, i.e. byte offset `reg*4`
  (`0x80bf1e50`), and `FUN_80bf2cb0(reg,val)` the write. `reg=0x2004` → BAR5+0x8010, which is
  `mmGRBM_STATUS`; `reg=0x2004` is *polled* for liveness all over `gc_open`, confirming it is
  live MMIO, not a shadow array. [C]
* **`softc+0x41148` is BAR2** (a different resource from the register BAR5). The 16 KiB window is
  `BAR2+0x4000 .. BAR2+0x8000`, i.e. BAR2 dword indices `0x1000..0x1fff` — a range the driver
  never touches with any of the register indices observed (all are ≥ 0x2000). Reading it yields
  `0xff`, i.e. an unimplemented/reserved aperture. [C] for the range, [X] for the content.

**Verdict on the mmap:** it is a user RW mapping of 16 KiB of raw BAR physical space, but a slice
the driver does not use. It is still a *write to a physical address* (the VM maps `*paddr` with
the requested protection; hardware used `PROT_READ|PROT_WRITE` and it succeeded). Its security
value is entirely "what does BAR2+0x4000 do when written", which is a cheap probe (§8, P1).
The earlier note in `pivot_findings.md` ("the GPU ring window") is **wrong** — the PM4 rings are
kernel buffers, see §5.

---

## 2. Dispatcher structure (`0x80924f60`)

Prologue:

```
80924f71  lea  r13, [rip+0x3237398]        ; stack canary global
80924f83  cmp  dword [0x83bc1b08], 0
80924f8a  jz   .go
          ... "### %s : all ioctl are ignored at system-suspend." ; return 1
80924fab  mov  rdi, [rdx+0x140]            ; td_ucred
80924fb8  call 0xffffffff808116b0          ; ebx = GC-ring-authid predicate
80924fbd  lea  rdi, [rbp-0x38]
80924fc3  call 0xffffffff806a4690          ; ctx = per-open gc context; [rbp-0x38]
80924fc8  test eax,eax ; jz dispatch
```
`ebx` is never re-assigned (only `TEST`/`CMP` at `0x80925107, 0x8092525e, 0x80925312,
0x80925363, 0x80925389, 0x80925f0e, 0x80925f64, 0x8092619f, 0x80926456, 0x8092653f,
0x80926567, 0x809267d9`). **`ebx = 808116b0(cred)` for the whole dispatch.**

The command selector is a **four-layer binary search over `r14 = cmd`** with four jump tables:

| table | VA | index base | entries | lea / jmp |
|---|---|---|---:|---|
| A | `0xffffffff81963508` | `cmd − 0xc0048116` | 16 | `0x80925426` / `0x80925434` |
| B | `0xffffffff81963548` | `cmd − 0x80048126` | 15 | `0x809258a7` / `0x809258b5` |
| C | `0xffffffff81963584` | `cmd − 0xc0048113` | 28 | `0x80925998` / `0x809259a6` |
| D | `0xffffffff819635f4` | `cmd − 0xc0108102` | 58 | `0x80925941` / `0x8092594f` |

A and C overlap on `0xc0048116..0xc0048125`; A is the outer switch, C is only reached for commands
A sends to its default (`0x80925846`, which re-dispatches). For `0xc0048117` and `0xc004811d` the
**A** entry wins (`0x80925832`). Everything not in a table falls through a compare chain ending at
`0x8092677e` (`local_50 = 0x16` → `EINVAL`) or at the shared epilogue `0x809267b7`.

Full table-A/B/C/D resolution:

<details>
<summary>table dumps (offset32 relative to table base)</summary>

```
A 0xc0048116->80925436  117->80925832  118->80925846  119->80925846  11a->80925846
  11b->80925846  11c->80925846  11d->80925832  11e..124->80925846  125->809257db
B 0x80048126->809258b7  127->80926258  128..133->8092677e  12a->809262c3  134->80926286
C 0xc0048113->809259a8  114->8092677e  115->809261e8  116->8092677e  117->809261c7
  118->80926196  119..11c->8092677e  11d->8092615a  11e->8092677e  11f->8092607e
  120..12d->8092677e  12e->80926214
D 0xc0108102->80925951  10b->80926399  11c->80925f05  120->8092607e  12c->809263b7
  13b->8092640a  everything else->8092677e
```
</details>

---

## 3. Command table

`dir/size` is decoded from `_IOC` bits 31:30 / 29:16. `gate` is the exact live predicate for **our**
runtime values `ebx = 808116b0 = 0`, `gen ∈ {2,3}` (see §0.2). `live?` therefore answers
"reachable from WebContent today".

| cmd | dir/size | body | gate (live values) | live? | what it does / validation |
|---|---|---|---|---|---|
| `0x4004812b` | OUT 4 | `0x809264a5` | `bit(0xfffffff3,gen)==0` | **yes** [X] | `FUN_80bf2f90(pipe?0:1, 0x226c)`, returns bits 0..8 and bits 9..10 → `*data` u16 pair. Register read only. |
| `0x40048135` | OUT 4 | `0x80926524` | same | **yes** [X] | `FUN_80bf1e50(0x203a)` → `*data`. Register read. (hardware returned 3) |
| `0x4004813a` | OUT 4 | `0x80925232` | `FUN_8053b610(ctx)` != 0 | **yes** [X] | `FUN_80ec3ff0(ctx)` → `*data`. Frame/queue state byte. |
| `0x4004813d` | OUT 4 | `0x8092530d` | `ebx==0` && bit(0xfffffff3,gen)==0 | **yes** [X] | `*data = (FUN_80bf48f0(ctx+0x2c pid) == 0)`. pid liveness. |
| `0x4004813e` | OUT 4 | `0x8092502a` | bit(0xfffffff3,gen)==0 | **yes** [X] | `FUN_8092ed90()` APU reset status → `*data`. (returned 0) |
| `0x40088136` | OUT 8 | `0x80925b7a` | bit(…) && `*data < 2` | **yes** | Sets `ctx[9]` or `ctx[10]` = value, `*(u8*)(queue+0xe0) = value`. Queue selection `*data==4` → `ctx+0x18` else `ctx+0x10`; only if that pointer equals `ctx+0x10`. No memory write outside ctx/queue. |
| `0x40088137` | OUT 8 | `0x809252ab` | none | **yes** [X] | `*data = FUN_80682610()` (u64 monotonic timestamp). |
| `0x40108129` | OUT 0x10 | `0x80925c3b` | bit(…) | **yes** | three register reads `0x2278/0x226e/0x2262` → `*data`, `*(u32*)(data+8)`. |
| `0x80048125` | IN 4 | default | — | no | falls to `0x8092677e` → `EINVAL`. Not implemented in this build. [C] |
| `0x80048138` | OUT 4 | `0x80925389` | `ebx != 0` | **no** | `ebx` is 0 ⇒ fail. If privileged: `FUN_8053b220/8053b2e0` = per-ctx suspend/resume of the queue (sx state at `softc+0x41280/0x41318`). |
| `0x8004813c` | OUT 4 | `0x8092516a` | `ebx==0` && gen ok | **yes** | `FUN_80926970(ctx)`: `ctx+0x5cb = 1`, `FUN_80e2f2a0(ctx+0x330)` — sets a "please stop" flag and wakes the GC worker. |
| `0x8004813e` | IN 4 | no body | — | **no** | no `CMP R14,0x8004813e` exists in this build; falls to the generic lookup at `0x809251e6` → `EINVAL`. [C] |
| `0x8004813f` | IN 4 | `0x80925259` | `ebx==0` && gen ok | **yes** | `FUN_809269c0(ctx+0x2c pid, *data)` = "set gfx_app_apu_reset_status": stores the 32-bit status in one of **6 static pid slots** (`0x83bc1d38..0x83bc1d78`) and sets `softc+0x41398/0x413a4/…/0x413d4`; no user pointer. |
| `0x80088140` | OUT 8 | `0x8092534d` | `FUN_806a0e80()!=0` && `ebx != 0` | **no** | `FUN_806a0e90(*data,data[1])` "GC clock/power" control; needs privilege. |
| `0x80108128` | IN 0x10 | `0x8092661c` | `ebx==0` && gen ok | **yes** | wait for TF ring idle, then `FUN_80bf3000(sel,0x2278/0x226e/0x2262, …)`, saves `ctx+0x240/+0x248`. Bounded register writes. |
| `0x80448124` | IN 0x44 | `0x8092603c` | `ebx==0` && gen ok + queue checks | **yes** | `FUN_80927560(ctx,data)` "wait_update_label": waits up to 1000 ms for `FUN_805b2c90(queue)` ≥ a label, then `FUN_80bc77b0(queue, data+4, *ctx)`. |
| `0x80888123` | OUT 0x88 | `0x8092509f` | `ebx==0` | **yes** | start-of-day attach: sets `ctx+0x550=1`, `sx_xlock`, `FUN_8059a010/1d0`, `FUN_80e3cf50`, `FUN_80cf2190(0xa7)`. Reads `data[8]` (= +0x40) for `FUN_80926b90(1,ddid,…)` — **dead**, OUT-only buffer is zeroed. |
| `0xc0048112` | RW 4 | `0x8092586b`-branch | — | ? | no dedicated body in this image; compare-chain → default/`0x16`. |
| `0xc0048113` | RW 4 | `0x809259a8` | `gen ≤ 3` | **yes** | reads `softc+0x412dc/0x412e0/0x412e4/0x41160`, returns a "GPU busy/reset" word. |
| `0xc0048114` | RW 4 | `0x809252bd` | none | **yes** | `sx_xlock(softc+8)`, read `softc+0x20`, `sx_xunlock`. A no-op barrier. |
| `0xc0048115` | RW 4 | `0x809261e8` | `ebx==0` && gen ok | **yes** | `*data = softc+0x41164; softc+0x41164 = 0` (read-and-clear a counter). |
| `0xc0048116` | RW 4 | `0x80925436` | `gen < 2` | **no** | `FUN_80747a30(td,8)` + `FUN_8053bf10` (legacy pipe init). |
| `0xc0048117` | RW 4 | `0x809261c7` | — | **yes** | returns `(0xfffffff0 >> gen) & 1`. |
| `0xc0048118` | RW 4 | `0x80926196` | `ebx == 1` | **no** | sets `softc+0x412d8 = 1`. |
| `0xc004811d` | RW 4 | `0x80925832`→`0x8092615a` | `gen < 2` | **no** | `FUN_8053d200(ctx, *data)` + `FUN_80caa920(ctx)`. |
| `0xc004811f` | RW 4 | `0x8092607e` | `gen<2 && gen==1` | **no** | `*data = 0`. Dead on gen 2/3. |
| `0xc0048125` | RW 4 | `0x809257db` | `gen ≤ 3` | **yes** | `FUN_8053bcd0(ctx)` + `FUN_80ec2fb0(ctx,&v)` → `*data = v`; also clears `ctx+0x5d8`. |
| `0xc004812e` | RW 4 | `0x80926214` | `ebx==0` && gen ok | **yes** | `*data = (ctx[0xc]!=0) \| (ctx[0x10]!=0)<<16 \| (ctx[0x8d]?0x20000:0)`. flags. |
| `0xc0088100` | RW 4 | chain | — | ? | no body; ends at default `0x16`. |
| `0xc0088101` | RW 4 | `0x8092581e` | `gen ≤ 3` | **yes** | if `data[1]==0` → `FUN_8053e2d0(ctx,1)`; then `FUN_8053bcd0(ctx)`. Queue flush. |
| `0xc0088109` | RW 4 | `0x809255ab` | `*data != 0` | **yes** | `copyout(&local(=0), *data, 4)` — writes 4 zero bytes to a *user* address given in `data[0]`; kernel dst is a stack local. Harmless (it is a user-address probe). |
| `0xc0088111` | RW 4 | `0x80925f36` | `ebx` | **yes** | logs `"# GC_IOCTL_DUMP Marker"`; the `"=== panic for scan"` path at `0x80925f64` is taken **only if `ebx != 0`**, so it is inert for us. [C] |
| `0xc008811b` | RW 4 | `0x80925a7b` | none | **yes** | if `ctx+0x180==0`: `copyout(0,\ fixed user VA 0xc80000000, 4)`, set `ctx+0x178 = 0x0000000c80000000`, then `ctx+0x180 = DMAP_BASE + pmap_kextract(vmspace->pmap, …)`; returns the u64 and does `*(u32*)(ctx+0x180) = 0` (clears a PTE). Address is **not** user-controlled. |
| `0xc008812d` | RW 4 | `0x80925724` | `*data ∈ {0,1}` | **yes** | `1` → `FUN_80ec3f60(ctx)`; `0` → `FUN_80ec3ed0(ctx)` → `*(u32*)(data+4)`. |
| `0xc0088132` | RW 4 | no body | — | **no** | the chain at `0x80925f28` only tests `0xc0088101/0xc0088111`; `0xc0088132` falls to `EINVAL`. Only `0xc0188132` is the frame-open. [C] |
| `0xc0088133` | RW 4 | `0x809264ff` | `gen ≤ 3` | **yes** | `FUN_8096ac00(queue)` → `*(u32*)(data+4)`; queue selected by `*data==4 && ctx[8]`. Frame close emulation. |
| `0xc00c810d` | RW 0xc | `0x80925832`→… | — | ? | routed through the queue-idle helper; no dedicated body found. |
| `0xc00c810e` | RW 0xc | `0x80926536`→`0x80927b10` | `ebx != 1` | **yes** | resource **destroy** keyed by `{kind,x,y}` from `data[0..2]` (magic `0x769c766/0x72e8e3c1/0xdb72af28` or `0xaf61f8b7/…`); index bounded to `{2,3}×{0..3}×{0..7}`, frees the object via `FUN_807f6e10` and zeroes the slot. |
| `0xc00c8110` | RW 0xc | `0x809260..` | gen ok | **yes** | validates two values ∈ `{0x4000..0x8000}` step 0x1000, waits for idle, writes regs `0x2232/0x2233`, saves `ctx+0x1a8/+0x1ac`. |
| `0xc0108101` | IN 0x10 | `0x80925cc1`+? | — | ? | compare-chain; no dedicated body found in this build. |
| `0xc0108102` | RW 0x10 | `0x80925951` | `gen ≤ 3` | **yes** | **SUBMIT**: `FUN_80927270(ctx,data)` → `gc_insert_indirect_buffer(ctx+0x10, data[1], *(u64*)(data+8), ctx->vmid)`. §5. |
| `0xc010810b` | RW 0x10 | `0x80926399` | none | **yes** | `*data = 0x1000000010; data[1] = 0x1000000010` (constant capability pair). |
| `0xc010811c` | RW 0x10 | `0x80925f05` | `ebx != 1` | **yes** | `FUN_80927cc0(ctx,data)` resource **query**: bounded slot index, `FUN_807f7740(obj, data[3])`. |
| `0xc0108120` | RW 0x10 | `0x8092607e` | `gen<2 && gen==1` | **no** | dead. |
| `0xc010812c` | RW 0x10 | `0x809263b7` | gen ok | **yes** | `FUN_80e23030(softc+0x1e0, *data, data[1], softc+0x28, softc+0x38)` = clearstate patch: count ≤ 0x400, `kmalloc(count*8)`, `copyin(user, buf, count*8)`, `FUN_80802b50` writes into `softc+0x28` with a computed size checked `< 0x2000`. §6.4. |
| `0xc010813b` | RW 0x10 | `0x8092640a` | `ebx==0` && gen ok | **yes** | `FUN_809277d0(data)` writes 0x20 bytes of clock/temp data (`FUN_80add210`). |
| `0xc0108139` | RW 0x10 | `0x80925ab8` | none | **yes** | `FUN_80ba0bb0(ctx+0x5d8,data[1])`, `FUN_8053bcd0`, `FUN_80ec2fb0` → `*data=label`, `data[1]=timestamp`. |
| `0xc0188109` | RW 0x18 | chain | — | ? | no dedicated body; ends at default. |
| `0xc018810a` | RW 0x18 | `0x80926438` | **`ebx == 1`** && gen∈{2,3} | **no** | `gc_submit_with_pid`: `pfind(pid)`, target `vmspace->vmid ∈ 1..14`, `gc_insert_indirect_buffer(ctx+0x10, data[2], *(u64*)(data+0x10), target_vmid)`. Blocked: `ebx=0`. |
| `0xc0188132` | RW 0x18 | `0x80925be6`/`0x809260c1` | gen ∈{2,3} | **yes** | frame open: `FUN_809276e0`. |
| `0xc020810b` | RW 0x20 | chain | — | ? | no body / default. |
| `0xc020810c` | RW 0x20 | `0x80926473` | **`gen ≤ 1`** | **no** | full submit with queue entry + EOP events (`FUN_80927370`). Dead on gen 2/3. |
| `0xc0288130` | RW 0x28 | `0x809251a0` | none | **yes** | `FUN_805b2e20(ctx)` which is `return 0`. Pure no-op. |
| `0xc030810c` | RW 0x30 | `0x809255d5` | — | ? | no dedicated body. |
| `0xc030810d` | RW 0x30 | `0x80925832`→… | — | ? | routed to the queue-idle helper (`FUN_8053bcd0`); no body. |
| `0xc0308119` | RW 0x30 | `0x80925bb3` | — | ? | no body. |
| `0xc030811a` | RW 0x30 | `0x80925832`→… | — | ? | routed to the queue-idle helper; no body. |
| `0xc030811e` | RW 0x30 | `0x80925196` | `*(u32*)(data+0x2c) != 0` | **yes** | `FUN_809270c0(ctx,data)` writes `ctx+0x1e4..0x200` from `data[1..7] & 0x7f` under a mask word; 8 queue-priority/size fields. Fully bounded. |
| `0xc0408120` | RW 0x40 | `0x80925ff3` | — | ? | compare-chain; default/`0x16`. |
| `0xc0408121` | RW 0x40 | `0x80926559` | `ebx != 1` && gen ≤ 3 | **yes** | `FUN_80927850(ctx,data)` resource **create**: slot index bounded `{2,3}×{0..3}×{0..7}`, local 0x30-byte descriptor → `FUN_807f6990(...)`. Magic-keyed variant uses a static table and is only reachable via `80810f80` (0x4801… authid). |
| `0xc0488131` | RW 0x48 | `0x80925b0b`/`0x80925e57` | queue checks | **yes** | frame open (second variant) → `FUN_80927690`. |
| `0xc0848119` | RW 0x84 | `0x80925a2e`/`0x809266c3` | none (subcmd) | **yes** | **LOD-report registers**: `data[0]==0x10001` → program regs `0x20ad..0x20b0` from `data[1..3]` with `vmid<<23`. `data[0]==0x18001` → gated by `FUN_80810f80` (0x4801 authid) → `FUN_80e15fd0/80e16010`. §6.1. |

Notes on the `?` rows: these constants exist as `MOV EAX,imm; CMP R14,RAX` tests in the chain but
have no body reachable in this build; they fall to `0x8092677e` (`EINVAL`) or into the shared
queue-idle helper. I resolved every table and every compare; the residual ambiguity is only inside
the four-layer tree, not in the handlers.

---

## 4. Reachability matrix — the two runtime switches

The hardware result decides both switches. This is the single most useful part of the audit,
because most "gated by authid" claims in the older notes were guesses; now they are decided.

* `ebx = FUN_808116b0(td->td_ucred) = 0` **[X]**, because `d_mmap` succeeded and it returns
  `EPERM` when `808116b0 != 0` (`0x8092e76e..0x8092e775`).
* `gen = *(u32*)(ctx+0x36c) ∈ {2,3}` **[X]**, because `0x4004813e` succeeded and its body requires
  `(0xfffffff3 >> gen) & 1 == 0` (`0x8092502e..0x80925041`); `0xfffffff3` has bits 2 and 3 clear.
  `gen` is set from `DAT_83bc1cac` in `gc_open` (`0x8092d…`: `*(u32*)(plVar19+0x36c) =
  DAT_83bc1cac`), which `gc_init` sets from `FUN_80682640()`/`FUN_80cf2190(0x8c/0x8d)`
  (`0x80928ad0..0x80928b9b`).

Live set (from §3): `0x4004812b/35/3a/3d/3e`, `0x40088136/37`, `0x40108129`, `0x8004813c/3e/3f`,
`0x80108128`, `0x80448124`, `0x80888123`, `0xc0048113/14/15/17/25/2e`, `0xc0088101/09/11/1b/2d/33`,
`0xc00c810e`, `0xc00c8110`, `0xc0108102`, `0xc010810b`, `0xc010811c`, `0xc010812c`, `0xc0108139`,
`0xc010813b`, `0xc0188132`, `0xc0288130`, `0xc030811e`, `0xc0408121`, `0xc0488131`, `0xc0848119`.

Explicitly **dead for us**: `0x80048138`, `0x80088140` (`ebx!=0`), `0xc0048116/1d/1f`
(`gen<2`), `0xc0048118` (`ebx==1`), `0xc020810c` (`gen≤1`), `0xc018810a` (`ebx==1`).

Consequence: **the reachable submit is `0xc0108102`**, a lean path that inserts an IB array into
the ring with our own vmid and does *not* allocate a queue entry, does *not* write EOP events, and
performs *no* GPU-address validation.

---

## 5. The submit primitive (`0xc0108102` → `gc_insert_indirect_buffer`)

### 5.1 The ioctl

`0xc0108102` = `_IOC(IN|OUT, 0x81, 0x02, 0x10)`. Body:

```
80925951  mov  rdi, [rbp-0x38]      ; ctx
80925955  mov  eax, 1
8092595e  cmp  dword [rdi+0x36c], 3 ; gen
80925965  ja   0x8092677e          ; EINVAL if gen > 3
8092596b  mov  rsi, r15             ; data
8092596e  call 0x80927270           ; gc_submit(ctx, data)
```

```
FUN_80927270(ctx, data):
  ctx->[0x280]++ ; ctx->[0x288]++                      ; statistics only
  FUN_80e22dc0(ctx->[2],            // ring object = ctx+0x10
               *(u32*)(data+4),      // num_ibs
               *(u64*)(data+8),      // user VA of the IB array
               *ctx);                // vmid
```

**User struct (0x10 bytes):**

```c
struct gc_submit_ibs {
    uint32_t flags;        /* +0x00  ignored */
    uint32_t num_ibs;      /* +0x04  0 => no-op; 1..0xfff */
    uint64_t ib_array_va;  /* +0x08  user VA, 16 bytes per entry */
};
```
No fence argument, no counter, no output. Returns 0 or an `0x804c00xx` SDK error.

### 5.2 `gc_insert_indirect_buffer` (`0x80e22dc0`, 1:1 decompiled)

```c
if (num_ibs == 0) return 0;
if (num_ibs >= 0x1000) return 0x804c000f;
if (FUN_805b2a20(ring, num_ibs*4, &slot) != 1) return 0x10;   /* ring space, dwords */
if (copyin(user_va, slot, num_ibs*0x10) != 0) { ... return 0x804c000e; }
for (i = 0; i < num_ibs; i++) {
    uint32_t op = *(u32*)(slot + 0x10*i + 0);
    uint64_t ad = *(u64*)(slot + 0x10*i + 8);
    if (op != 0xc0023300 && op != 0xc0023f00) return 0x804c0010;   /* invalid opcode */
    if ((ad & 0xfffff00000000) == 0)          return 0x804c0011;   /* invalid ib_size */
    *(u64*)(slot + 0x10*i + 8) = (ad & 0xfffffffffffff) | ((vmid & 0xf) << 0x38);
}
FUN_805b2b60(ring, &slot_end, 0);   /* commit: advance WPTR + doorbell */
```

Key points, all **[C]**:

* The ring slot is `num_ibs*4` dwords and the copyin is `num_ibs*0x10` bytes — **same size**;
  no overflow, and `num_ibs < 0x1000` bounds it to 64 KiB.
* The 16-byte record is the **raw 4-dword PM4 indirect-buffer packet**. The driver's own
  constructor `FUN_80e23890` (`0x80e23890`) emits exactly
  `{0xc0023300, (u32)addr, (u32)(addr>>32), 5}` — the last dword is the next packet header,
  which is why the kernel's "nonzero" check (`ad & 0xfffff00000000`) passes even for a small
  user VA (the `5` sits in bits 32..34).
* **The GPU address is entirely user-controlled** (dwords 1..2; only bits 56..59 of the qword at
  +8 are overwritten with the vmid). The **size field embedded in the packet** is also
  user-controlled. Nothing looks the address up in the process's GPU-VA map, the dmem container,
  or a range table.
* `vmid` is `*ctx` (u32 at ctx+0), set at open from `vmspace+0x1ec`; the caller cannot choose it
  here.
* `FUN_805b2b60` → `FUN_805b2aa0` is the doorbell/commit: it updates the ring's wptr and writes
  `*(u64*)(ctx+0x98 + (*(int*)(ctx+0xc)/2)*8) = FUN_809d6830(ring)` — i.e. the **queue index is
  driver-computed**, never user-supplied. So there is no user-controlled doorbell.

### 5.3 What the GPU address means (translation model)

* `gc_open` opens a GPU VM space per process: `FUN_80bf9780(vmspace)` = `gbase_gvmsw_open`
  (`0x80bf9780`). It allocates a **vmid** (`FUN_80bf26d0(vmid, 0, 0x1000000000000, vmspace, …)`,
  a 2^48 VA window), stores it at `vmspace+0x1ec`, and bumps a `vmid_assigned` refcount. So the
  address space is `0..2^48` with the process's own pagetable and a PASID.
* `FUN_80afbfb0(vmspace->pmap, va)` is the page-table walk (`0x80afbfb0`): it indexes
  `pmap+0x20` page-directory entries, then the DMAP at `0xffff800000000000`, and returns the PA.
  It is called by `0xc008811b` on the **user VA** `0xc80000000`, which is also the value returned
  to userland as the "GPU VA space base". **So GPU VA == the process's user VA in the same
  pagetable.**
* Therefore an unvalidated IB address is *implicitly* checked by the GPU MMU: it can only fetch
  from pages mapped in the caller's own address space. It is **not** an arbitrary-physical-address
  primitive by itself. **[C]** for the mechanism.
* The DMEM allocator hands out VAs in the `0x2000_0000_0000` range (`0xc0288011` returned
  `0x2000428000` on hardware) — those are also process VAs in the same pagetable, which is why
  `mmap_dmem` installs PTEs there. So a game's IB is normally a DMEM VA.

### 5.4 `0xc018810a` (`gc_submit_with_pid`) — cross-process variant, blocked

```c
FUN_809272a0(ctx, data):
  if (!ctx->ring) return 0x804c0001;
  p = pfind(*(u32*)data);                        /* data+0 = target pid */
  if (!p) return 0x804c0013;
  vmid = *(int*)(*(u64*)(p+0x200) + 0x1ec);      /* target vmspace vmid */
  mtx_unlock(p+0x148);
  if ((u32)(vmid - 0xf) > 0xfffffff1) return 0x804c0005;  /* requires vmid in 1..14 */
  return FUN_80e22dc0(ctx->ring, *(u32*)(data+8), *(u64*)(data+0x10), vmid);
```
Struct: `{u32 pid; u32 pad; u32 num_ibs; u32 pad; u64 ib_va;}` (0x18). It would let us make the
GPU fetch IBs with **another process's PASID** (cross-process GPU read/execute) with no ownership
check. **It requires `ebx == 1`** (`0x80926456: mov edx,ebx; xor edx,1`), which WebContent does not
have — so it is **not reachable**. Keep it as the first thing to re-test if the authid gate is ever
bypassed.

---

## 6. Other live handlers worth knowing

### 6.1 `0xc0848119` — user-controlled GPU DMA target registers

`_IOC(IN|OUT, 0x81, 0x19, 0x84)`. Decoded (`0x809266c3..0x80926946`):

```c
if (*(u32*)data == 0x18001 && FUN_80810f80(cred)) {      /* 0x4801.. authid only */
    r = FUN_80e15fd0(*(u32*)(data+4)); if (!r) FUN_80e16010(1);   /* power/clock */
} else if (*(u32*)data == 0x10001) {                     /* NO authid gate */
    FUN_8053d720(ctx);
    a = *(u32*)(data+4); b = *(u32*)(data+8); c = *(u32*)(data+0xc);
    if (c == 0) { a = b = 0; af = b0 = 0; }
    else {
        if ((b==0 && (c&3)==0) || ((a+0x20)&0x7ff)!=0x40 || (a+0x20)<0x1040) return EINVAL;
        if (c & 0x3fc) { FUN_80add850(0); log("disable CGCG in this title"); }
    }
    b0 = ((*ctx & 0xf) << 0x17) | (c & 0xdfbffffc) | 0x20000000;
    while (FUN_80bf1e50(0x2004) < 0 && --retries) ;      /* wait GRBM idle */
    FUN_80bf2cb0(0x20ad, a);
    FUN_80bf2cb0(0x20ae, b);
    FUN_80bf2cb0(0x20af, c & 3);
    FUN_80bf2cb0(0x20b0, b0);
    ctx->[0x1b0]=a; ctx->[0x1b4]=b; ctx->[0x1b8]=c&3; ctx->[0x1bc]=b0;
}
```

Why this is the best "GPU writes where I say" candidate:

* The same register quad is used by `FUN_8053d7b0` (`0x8053d7b0`, "gc_stop_lod_report") as a
  **GPU DMA report buffer**: it fills a 0x1040-byte kernel buffer with `0xff`
  (`mov byte [lVar1+lVar4], 0xff` loop), then writes
  `reg 0x20ad = 0x1040` (size), `0x20ae = addr>>6`, `0x20af = addr>>0x26`,
  `0x20b0 = 0x30080000` (control, vmid in bits 23..26), then **waits for the GPU to write**
  (`*(int*)(buf+4) != -1 && *(int*)(buf+0x83c) != -1`).
* `0xc0848119` writes `a` (size-like), `b` (address bits 6..37), `c&3` (address bits 38..39),
  and a control word with **our vmid** in bits 23..26. The guard only sanity-checks `a`.
* The address is a 40-bit value constructed from `b`/`c`, i.e. it can name any 1 TiB range.
  If the hardware treats this register as a **physical** address (the driver's own `addr` value
  comes from a resource/PA-ish field `softc+0x1c8`, not from a `pmap_kextract`), then this ioctl
  is a **user-programmed GPU DMA write to an arbitrary physical address**. If it is a GPU VA, it
  is limited to our pagetable.
* No authid, no gen gate, no `ebx` check. Reachable today.

The 0x10001 encoding is ambiguous only in the exact meaning of `a` (size vs. base). The guard
`(a+0x20)&0x7ff == 0x40 && a+0x20 >= 0x1040` and the driver's own `0x1040` constant are close but
not identical, so I flag the semantic as **[H]** and give a discriminating probe (§8, P4).

### 6.2 Resource slots: `0xc0408121` / `0xc010811c` / `0xc00c810e`

`FUN_80927850` (create, `0x80927850`), `FUN_80927cc0` (query, `0x80927cc0`),
`FUN_80927b10` (destroy, `0x80927b10`). All three take `{u32 kind; u32 x; u32 y; …}` with the
index validated as `kind ∈ {2,3}`, `x ≤ 3`, `y ≤ 7` (`iVar14 - 3U < 0xfffffffe` and
`7 < uVar3 || 3 < uVar2`), so the slot index is at most
`(kind-1)*0x20 + x*8 + y + 0x19 = 0x78` dwords into a table at `ctx+0x64`. Object pointers live at
`ctx+0x168 + (kind-1)*0x100 + x*0x40 + y*8`. Object lifecycle uses `FUN_807f6e10/807f7740/
807f6990/807f7010` (the gbase resource manager). The "magic" path
(`0x769c766/0x72e8e3c1/0xdb72af28` and `0xaf61f8b7/0x8b4cdd90/0x99f68d6c`) is only taken when
`FUN_80810f80(cred)` (0x4801.. authid) is true, and then the index fields come from a static table
(`0xffffffff81963710`/`0x…30`), not from user data. Bounds are tight; no bug found.

### 6.3 Frame / queue: `0xc0188132`, `0xc0488131`, `0xc0088133`

`FUN_809276e0` (`0x809276e0`): `if (data[0]!=4 || ctx[8]==0) sel=0x10 else sel=0x18`; then
`if (0x104 < (u32)data[1]) return 0x16;` and `FUN_8096a780(queue, data[1], *(u64*)(data+2))`.
`FUN_80927690` (`0x80927690`) is the close path with `FUN_8096a540(uVar1, data+1, *ctx, piVar4)`.
The count is bounded at 0x104 and the queue pointer is `ctx+0x10`/`+0x18` (driver-owned). I did
not fully audit `FUN_8096a780/8096a540` (they are frame/graphics resource code); mark as residual.

### 6.4 `0xc010812c` clearstate patch

`FUN_80e23030` (`0x80e23030`):
```
if (count >= 0x401) return EINVAL;
sz = FUN_80802ad0(count); if (sz >= 0x2000) return EINVAL;
buf = kmalloc(count*8);
copyin(user_va, buf, count*8);            /* count*8 bytes, exactly what is read */
FUN_80802b50(softc+0x28, buf, count);     /* reads 2 u32 per iteration, count iterations */
```
`FUN_80802b50` also bounds each entry (`if (uVar5 < 0x400)`) and the destination size is the
`FUN_80802ad0(count)` value that was checked `< 0x2000`. Both lengths agree (count*8). **No
overflow found**; the only assumption is that `softc+0x28` really points at a ≥0x2000 buffer
(allocated in the gbase attach), which I could not confirm statically. [C] for the code, [H] for
the buffer size.

### 6.5 Checked and clean in the live set

* `0xc030811e` — writes 8 fields `ctx+0x1e4..0x200`, each `& 0x7f`, selected by a mask word.
* `0xc00c8110` — writes regs `0x2232/0x2233` after restricting both to `{0x4000,0x5000,0x6000,
  0x7000,0x8000}`.
* `0xc0088109` — `copyout(&stack_zero, *(u64*)data, 4)`: the kernel pointer is a stack local; the
  user pointer is range-checked by copyout. Not a kernel write.
* `0xc008811b` — fixed VA `0xc80000000`; both the "copyout to fixed user VA" and the "clear one
  PTE" use driver-computed addresses. Not user-controlled.
* `0x80888123` — reads `data[8]` (offset 0x40) from an OUT-only buffer, which `sys_ioctl` zeroes;
  the `FUN_80926b90(1, ddid, …)` path is dead.
* `0xc0288130` — calls `FUN_805b2e20` = `return 0`.
* `0xc0088111` — its `"=== panic for scan"` (`0x80ec4900(0xe,…)` + `UD2`) is behind `ebx != 0`
  (`0x80925f64: test ebx,ebx; jz epilogue`), so it only logs for us.
* `0xc0108139` → `FUN_80ba0bb0(ctx+0x5d8, data[1])`: writes 0x10 bytes at
  `ctx+0x5d8+0x10+idx*0x18` (pointer) `+0x1c`; `idx` is arithmetically forced to 0..1
  (`(x+1) - (((x+1) - ((x+1)>>31)) & ~1)`), and the destination pointer comes from `ctx`. Bounded.
* `0xc010811c` → `FUN_807f7740(obj, data[3])`: `data[3] >> (obj[0x48]&31)` must be 0, then stores
  it at `*(u64*)(obj+0x68) + (obj[0x70]/2)*8`. Object-owned, bounded.

---

## 7. Ranked candidates

Ranked by (corruption/primitive potential × reachability). "Reachability" uses the proven runtime
values (`ebx=0`, `gen∈{2,3}`).

### C1 — `0xc0108102`: unvalidated GPU command submission from arbitrary user memory **[C, live]**

* **What:** one 16-byte ioctl (`{flags, num_ibs, ib_va}`) makes the kernel `copyin`
  `num_ibs*16` bytes of IB packets from a user VA and command the GPU to execute the IBs at the
  addresses/sizes embedded in them. Kernel validation: opcode ∈ {`0xc0023300`,`0xc0023f00`} and a
  sloppy nonzero test. No address validation, no size validation, no capability check, no gen
  restriction beyond `gen ≤ 3`.
* **Why it matters:** this is full PM4 command execution in the caller's PASID. PM4 contains
  memory-writing packets (`WRITE_DATA`, `COPY_DATA`, `EVENT_WRITE`) and register/state packets.
  The GPU is a DMA master executing attacker-authored command buffers. The open question — the
  one that decides whether this is a kernel primitive or just "normal AGC" — is whether any PM4
  packet reachable from a *user* ring can write **GPU registers / vmid 0 / a physical address**
  (e.g. a packet that is not address-translated, or a `SET_*`/`EVENT_WRITE`-to-register form).
  On AMD hardware `EVENT_WRITE` has an "interrupt/register" variant and the CP will happily write
  certain registers; if that is enabled here, we can reprogram the CP/GMC from user memory.
* **Also:** because the IB packets are the raw ring dwords, the *size* field is ours; a huge size
  makes the CP fetch far past the IB, i.e. it executes whatever follows in our address space (or
  faults). That is a way to reach data we did not intend to submit.
* **Probe P2 (safe):** `struct {0, 0, 0}` → `0xc0108102` must return 0 (proves gate + path, no
  ring use). Then `{0, 1, ib_va}` with `ib_va` = a 0x1000 anon page holding the driver's own
  template `{0xc0023300, (u32)page, (u32)(page>>32), 5}` and the page containing PM4 NOPs
  (`0xc0001000`, or `0x00000000` type-0 NOP). Expect 0.
* **Probe P3 (proof of execution, run last):** put in the IB page a PM4 `WRITE_DATA`/`EVENT_WRITE`
  that stores a magic u32 into a second anon page we own, submit, then poll the page. If the magic
  appears, user-authored PM4 is executing → C1 is a live GPU command engine. Do this on a cold
  boot; a malformed packet can hang the CP (watchdog may not recover).
* **On success, next step:** a register-write packet (or `EVENT_WRITE` with the register bit) to
  `0x20ad..0x20b0`/CP ring base, i.e. the same quad as C4 but from the ring instead of an ioctl.

### C2 — `d_mmap`: 16 KiB RW mapping of `BAR2+0x4000` **[C for the path, X for 0xff content]**

* **What:** `*paddr = *(u64*)(softc+0x41148) + 0x4000 + offset`, `offset < 0x4000`; `si_drv1` is
  the 0x413e0-byte `gc_softc` at `0xffffffff83b809a0`; `softc+0x41148` is the GC BAR2 resource
  start captured at attach (`0x80928aa2`). The VM maps that physical page with the requested
  protection; hardware confirmed RW.
* **Why it matters:** this is a direct user RW mapping of device physical space with no capability
  check beyond `808116b0 == 0` (which WebContent passes). If any register implemented in
  `BAR2+0x4000..0x8000` is a DMA/engine control, it is a one-`mmap` hardware primitive. The
  observed `0xff` says this slice is currently unpowered/unimplemented, which is why I rank it
  below C1 — but it is one read/write away from being enormous.
* **Probe P1 (zero risk):** `mmap` all four pages (`offset 0,0x1000,0x2000,0x3000`), read the
  first 8 bytes of each, then write `0xdeadbeef` to `+0` and read back; also write a walking-1
  pattern to each dword of page 0 and re-read. Interpretation: RAM-like → it is a VRAM/aperture
  window (then check whether a write is visible through a *second* mapping of the same page, which
  would prove aliasing); MMIO-like (write ignored / reads 0xff) → unimplemented, drop it.
* **Also:** because the paddr is `BAR+0x4000` and only offset < 0x4000 is allowed, the maximum
  reachable range is fixed; there is no offset arithmetic bug (the compare is `ja` on `0x3fff`).

### C3 — `0xc0848119` subcmd `0x10001`: user-programmed GPU DMA-write registers **[C live, H semantics]**

* **What:** writes `reg 0x20ad = a`, `0x20ae = b`, `0x20af = c&3`,
  `0x20b0 = (ctx->vmid<<23) | (c & 0xdfbffffc) | 0x20000000`, i.e. a 40-bit address
  (`b`<<6 | (`c&3`)<<38), a size-ish `a`, and a control word carrying **our vmid**. Guard:
  `(a+0x20)&0x7ff == 0x40 && a+0x20 >= 0x1040` (and `b|(c&3)` nonzero). No authid/gen gate.
* **Why it matters:** the driver's own use of this quad (`FUN_8053d7b0`) is a GPU **write** target:
  it fills a 0x1040 buffer with `0xff`, programs size/address/control, and waits for the GPU to
  deposit records. The user gets the same programming interface with an arbitrary address.
  * If the address is a GPU VA: the GPU writes into our own pagetable (no escalation), but the
    **size** is ours and the "report" is generated by a GPU block we do not control the contents
    of.
  * If the address is **physical** (the driver passes `softc+0x1c8`, not a `pmap_kextract` result,
    in its own call), this is a **user-controlled GPU DMA write to an arbitrary physical
    address** — i.e. a physical R/W primitive for the CPU-visible part, and a way to corrupt
    kernel memory from the GPU.
* **Probe P4 (discriminating, run late):** `a = 0x1020` (passes the guard: `0x1040 & 0x7ff ==
  0x40`), `b = (X >> 6)`, `c = ((X >> 38) & 3)`, with `X` = the **physical address** of a page we
  can also read via `/dev/dmem`/`g*` or simply a DMEM PA (we can get one from
  `0xc0288011`), and separately `X` = the same page's user VA. Call with `data[0]=0x10001`,
  then read the page. A change in the *physical* page (observed through a second mapping) but not
  in the VA page proves physical addressing. If neither changes, the LOD-report engine needs an
  enable bit (try `c |= 0x80000`-style bits from the driver's `0x30080000`).
  **Caution:** pointing a DMA engine at a random PA is a panic risk; only target a page we own.

### C4 — `0xc008811b`: kernel PTE clear for the GPU-VA base **[C, not user-controlled]**

* Returns `0xc80000000` (the per-process GPU VA base) and does
  `*(u32*)(DMAP + pmap_kextract(vmspace->pmap, 0xc80000000)) = 0` — a kernel write of 0 to a PTE.
  Also `copyout(4 zero bytes, 0xc80000000, 4)` to that fixed user VA.
* Only interesting if the VA were user-controlled; it is a constant. Keep as an oracle: it tells
  us the GPU-VA base and proves the kernel can clear GPU PTEs from this path. **[C] negative**.

### C5 — `0xc010812c` clearstate patch **[C code, H buffer size]**

* `count ≤ 0x400`, `count*8` alloc + `copyin`, destination size `FUN_80802ad0(count) < 0x2000`.
  Lengths agree; the only unknown is whether `softc+0x28`'s buffer is really 0x2000 bytes. If it
  is smaller, the "computed size < 0x2000" check is off-by-buffer and the patch writer overflows a
  kernel buffer with user-controlled dwords — a clean heap overflow. This is the one place in the
  live set where user data is written into a kernel buffer under a *computed*, not literal, bound.
  Worth one decompile of the gbase attach allocation at `softc+0x28` if the GPU lanes stall.

---

## 8. Probe plan (one boot, ordered, no hardware done yet)

Reuse the proven `payload.probe283` harness (`open /dev/gc`, syscalls `ioctl=0x36`, `mmap=0x1dd`).
All of these use only the GC cdev.

| # | probe | calls | expected / meaning |
|---|---|---|---|
| P0 | `ioctl(gc, 0xc0108102, {0,0,0})` | 1 | `0` ⇒ the submit gate (`gen ≤ 3`) is open and the path is live. `-1/errno 22` ⇒ something in my gen inference is wrong; stop. |
| P1 | mmap pages 0..3 (offset 0,0x1000,0x2000,0x3000), read 8 B each; write `0xdeadbeef` @page0+0, read back; munmap | ~6 | Distinguishes RAM aperture vs MMIO hole. Record first 32 B of each page. |
| P2 | `ioctl(gc, 0xc0108102, {0,1,&ib})` with `ib={0xc0023300, &page, &page>>32, 5}`, page = 0x1000 of `0x00000000` (type-0 NOP) | 1 | `0` ⇒ IB accepted and committed; the GPU ran NOPs. (`0x804c0010` ⇒ opcode rejected; `0x10` ⇒ ring full/no ring.) |
| P3 | same, but the IB page contains a PM4 `EVENT_WRITE`/`WRITE_DATA` that stores `0x4f4b` into a second owned page; poll it | 2-3 | Magic appears ⇒ user PM4 executes (C1 proven). Run last; a bad packet can hang the GPU. |
| P4 | `ioctl(gc, 0xc0848119, {0x10001, 0x1020, b, c})` with `(b,c)` = address of an owned DMEM page >>6 / >>38; read the page | 1-2 | A GPU-written record in the target page ⇒ C3 confirmed and the address form identified. `-1` ⇒ guard/engine mismatch (try `a=0x1220`, `c|=0x80000`). |
| P5 | `ioctl(gc, 0x4004812b/35/3a/3d/3e)` and `0x40088137`, `0x40108129` with 16-byte OUT buffers | 7 | Inventory of live queries; already partially known (2b→0, 35→3, 3a→0, 3d→0, 3e→0). Gives ring/queue state for P2/P3. |

Order matters: P0/P1/P5 are side-effect-free; P2 commits one NOP IB; P3 and P4 are the risky ones
and go last. One exploit per cold boot as usual.

## 9. Do-not-probe

| command | why |
|---|---|
| `0xc020810c`, `0xc018810a` | blocked (`gen≤1` / `ebx==1`); issuing them is harmless but pointless — do not spend a boot. |
| `0x80048138`, `0x80088140`, `0xc0048118` | blocked by `ebx`; if a future run has `ebx=1`, `0x80048138` can suspend/resume the queue. |
| `0xc0088111` | its panic path is behind `ebx!=0`; inert for us, but do not flip `ebx` and call it. |
| `0xc010812c` | only if you have confirmed the `softc+0x28` buffer size (C5). |
| any `0xc0108102` submit with a bogus IB address | a CP fetch to an unmapped VA is a GPU fault/hang; use a mapped page and NOPs first. |

---

## 10. Residual questions (in priority order)

1. **Is there a PM4 packet reachable from a user ring that writes GPU registers / bypasses the
   PASID?** This is the whole ballgame for C1. It is a hardware/PM4 question, not a kernel-source
   question; P3 + a register-write packet answers it. Static hint: the driver itself never builds
   register writes into the *ring* except through `gc_pm4_wait_reg(_mem)` (which uses the
   `0x306d`/`0x3c00` register-space packets with a **WAIT**, not a write) — but the CP accepts
   more than the driver emits.
2. **What exactly does `0xc0848119`'s `a` mean, and is the report address physical?** P4.
3. **What is BAR2?** Enumerate the PS5 PCI BARs (device id / BAR sizes) or read `rman` via the
   same KASLR read primitive; the answer decides whether P1 is a VRAM window or a dead hole.
4. `softc+0x28` buffer size (C5) — one decompile of the gbase attach allocation.
5. Frame path `FUN_8096a780`/`FUN_8096a540` (`0xc0188132`/`0xc0488131`) — not audited; count is
   bounded at 0x104 and the queue is driver-owned, so low priority.
6. If `ebx` is ever 1 (another process / another authid), `0xc018810a` becomes a cross-process GPU
   submit with a `pfind`-only check — see §5.4. That would be the top candidate, above C1.

---

## Appendix A — reproduction

* Ghidra headless on `/tmp/opencode/ghproj_i` (copy of `dump/ghproj`), scripts
  `DecompList.java` / `DumpRange.java`, output `decomp_out.txt`, `decomp_b..e.txt`,
  `range_out.txt`.
* Jump tables resolved by `tables2.py` (offsets are `int32` relative to the table base).
* Raw instruction quotes re-checked with `/tmp/opencode/agent_i/kdis.py <VA> <n>` (capstone 5.0.7,
  segment map above).
* Xref search: `/tmp/opencode/agent_i/findrefs.py 0xffffffff83bc1ae8` (RIP-relative + imm),
  `findcall.py 0xffffffff809288b0`, `findimm.py 0x20ad`.
* Hardware: probe282 `open("/dev/gc")=5`; probe283 `ioctl(0x4004813e)=0`,
  `mmap(...)=0x9d0000`, `errno=0` (pivot_findings.md BREAKTHROUGH).

---

# 11. Follow-up: GPU VA model, ring, NOP, and re-ranking after probe284

**Hardware input for this section (probe284):** `ioctl(gc,0xc0108102,{0,0,0}) → 0`;
`ioctl(gc,0xc0108102,{0,1,&rec})` with `rec = {0xc0023300, ib_lo, ib_hi, 5}` and `ib` = a
0x1000 stage page of `0x00` → **returned 0 (committed) and the browser process died
immediately** (OS survived). `gc_mmap` maps only offset 0 (0xffffffff); offsets
0x1000/0x2000/0x3000 → EINVAL. The driver's own IB constructor `FUN_80e23890` has one caller,
`0x8053ca57`, which passes `[[ctx+8]+0xa0]+0x54000` as the **CPU** buffer and
`[[ctx+8]+0xb0]+0x54000` as the **GPU** address.

Short version: **the static model is confirmed — GPU VAs are a separate, explicitly-allocated
address space (per-vmid GVM page tables, not the process pmap). `[+0xa0]` is the CPU VA and
`[+0xb0]` is the GPU VA of the same buffer; there is no linear relation. A stage/user VA is
never a valid GPU VA.** The IB descriptor you sent matched the driver's own template, so the
fault was the *address*, not the packet. `0xc010812c` is the live, non-faulting way to put
user-controlled PM4 into a **vmid-0** IB.

## 11.1 Q1 — definitive GPU VA model

### It is a separate per-vmid page table, not the process pmap

`FUN_80bf26d0` (`gbase_alloc_vm_space_internal`, `0x80bf26d0`) is the only place a vmid's address
space is created. It (a) **requires `start_va == 0` and panics otherwise**
(`0x80bf26d0`: `if (param_2 != 0) { ... "%s vmid:%ld start_va should be 0. start_va:0x%lx\n"
gbase_alloc_vm_space_internal ... UD2 }`), (b) allocates a **0x1000-byte page-table page** per vmid
(`kmem_alloc_contig(0x1000,...)`, `0x80bf26d0` first branch), (c) fills it with
`0x40000000000000` entries (`0x200` qwords), and (d) keeps a per-vmid record of
`{vmid, vmspace=param_4, size=param_3, PT page, ...}` at `0x83dea570 + vmid*0x100`
(`(&DAT_83dea580)[vmid*0x20] = param_3`, `(&DAT_83dea5b8)[vmid*0x100] = param_4`).

The PT base is then programmed into GC registers per vmid by
`_gbase_set_context_base_addr_reg` (`FUN_80bffb10`, `0x80bffb10`):

```
hub 0: reg 0x28eb + vmid*2 = ((va & ~0x3f) + 5) & 0xffffffff     ; PT base lo
       reg 0x28ec + vmid*2 = (va >> 0x20)                        ; PT base hi
hub 1: reg 0x1a72b / 0x1a72c + vmid*2
```
(`FUN_80bffb10`: `iVar6 = (int)(param_3 & 0xffffffffc0) + 5;` then `DAT_83dea538[uVar1] = iVar6`
where `uVar1 = 0x28eb + param_2*2`.) So **each vmid has its own page table, and the GPU walks it
via the per-vmid base registers**. That is a GVM/IOMMU page table; it is not `vmspace->pmap`.

### Every GPU buffer is (CPU VA, GPU VA) with an explicitly allocated GPU VA

The canonical allocator pair is:

```
FUN_80e2c380(size, desc)                      0x80e2c380
    n  = max(size, 0x4000)
    p  = kmem_alloc_contig(n, 0x101, 0, -1, 0x4000, 0, 6)
    desc[0] = p            ; CPU VA
    desc[1] = n            ; size
    *(u32*)(desc+4) = 1    ; +0x20 flags

FUN_80e2c480(desc)                            0x80e2c480
    pa = FUN_80aecce0(desc[0])                 ; VA->PA
    desc[2] = 0
    rc = FUN_80bf72f0(pa, desc[1], 0x1000, 0x161, desc+2)   ; -> desc[2] = GPU VA

FUN_80bf72f0 (gbase_map_to_vmid0)             0x80bf72f0
    ... lVar4 = FUN_80b7f2e0(size, align, 0)   ; GPU VA allocator (FUN_80b7f2e0 -> 0x80b7f3a0)
        uVar2 = FUN_80bf39f0(0, pa, lVar4, size, prot)      ; vmid = 0
        *param_5 = lVar4                    ; returns the GPU VA

FUN_80bf39f0 (gbase_map)                      0x80bf39f0
    if (no vm space for vmid) -> "no vm space"; overlap -> "busy"
    obj = uma_zalloc(DAT_83dea560 /* "gbase_vm_map", 0x28 */)
    FUN_80bf3cc0(vmid, pa, va, size, prot | 0x3000000000000)   ; write the PTEs
    *obj = {va, size, 0}; insert into the per-vmid range tree
```

So the **descriptor layout** used everywhere is:

| off | field |
|---:|---|
| `+0x00` | CPU VA (`kmem_alloc_contig` result) |
| `+0x08` | size |
| `+0x10` | **GPU VA** (returned by `gbase_map`) |
| `+0x20` | flags/valid |

and the pair `[+0xa0] = cpu`, `[+0xb0] = gpu` in `FUN_8053c9f0` is exactly descriptor `+0x00`
and `+0x10` of the 0x56000-byte "GC_SRB" region allocated with
`FUN_80e2c380(0x56000, softc+0xa0)` + `FUN_80e2c480(softc+0xa0)` in `FUN_809282b0`
(`0x809283xx`, see 11.4). Hence the `+0x54000` in the driver's own IB constructor
(`FUN_8053c9f0`: `lVar1=[softc+0xa0]; lVar2=[softc+0xb0]; FUN_80e23890(ring, lVar1+0x54000,
lVar2+0x54000, ...)`).

**There is no GPU-VA↔CPU-VA identity or fixed offset.** The GPU VA comes from the gbase VA
allocator, independently of the kernel VA of the buffer. (The `0xffff8000...` arithmetic in
`FUN_80b99900`/`FUN_80afbfb0` is the *DMAP* translation for physical pages, not a GPU VA.)

### Consequence for the probe

A stage page / `mmap` VA / `MAP_ANON` page is mapped only in the process pmap. The GPU walks the
vmid page table, which was created empty (`0x40000000000000` "not present" entries) and is
populated only by `gbase_map` calls. Nothing in the gc path calls `gbase_map` for user memory
(11.5). Therefore **a user VA can never be a valid IB address**, and the IB fetch faulted exactly
as the model predicts. (For completeness: this is also why `0x4004812b`/`0x203a` etc. are MMIO
*register* reads via BAR5 while every DMA buffer goes through `gbase_map`.)

## 11.2 Q2 — the ring: allocation, GPU VA, and how to read it

### Allocation and activation (all at attach, not per-open)

`FUN_809282b0(softc, 1)` (`0x809282b0`) is the GC buffer allocator. For each buffer it calls
`FUN_80e2c380(size, desc)` + `FUN_80e2c480(desc)`, which gives every one of them a vmid-0 GPU VA:

| softc | size | purpose |
|---|---:|---|
| `+0x28` (cpu) / `+0x38` (gpu) | 0x2000 | clearstate IB buffer |
| `+0x50` / `+0x60` | 0x1000 | writeback space |
| `+0x78` / `+0x88` | 0x1000 | eop dst area |
| `+0xa0` / `+0xb0` | 0x56000 | GC_SRB region (3 rings at +0, +0x1c000, +0x38000; see `FUN_8053b060`) |
| `+0x168` / `+0x178` | 0x8000 | ddidring_hp3d |
| `+0x190` / `+0x1a0` | 0xc0000 | mqd_chunk |
| `+0x1b8` / `+0x1c8` | 0x4000 | lod stats buffer |

and three queue objects via `FUN_805b1e30(pipe,queue,BAR5_va)` (`0x805b1e30`), stored at
`softc+0x1e0`, `+0x1e8`, `+0x1f0`. Each queue object is 0x148 bytes and contains three more
descriptors:

```
obj+0x10 : ring   (0x200000 for pipe0/queue0, else 0x80000)  -> obj+0x18 cpu, obj+0x20 gpu
obj+0x38 : 0x4000                                            -> obj+0x40 cpu, obj+0x48 gpu
obj+0x60 : 0x4000                                            -> obj+0x68 cpu, obj+0x70 gpu
```

The CP is then told where the ring is by `initializeRing` (`FUN_805b22a0`, log string
`"initializeRing"`), reached from `FUN_805b2280(queue,1)` in the tail of `FUN_809282b0`:

```
uVar2 = FUN_809d65c0(*(u64*)(queue+0x88))        ; ring address accessor
FUN_80bf3000(hub, 0x30e6, uVar2 >> 8)            ; ring base lo  (bits 8..39)
FUN_80bf3000(hub, 0x30e7, uVar2 >> 0x28)         ; ring base hi
FUN_80bf3000(hub, 0x30de, queue[0x12])           ; ...
FUN_80bf3000(hub, 0x30e0, 1)                     ; activate
   ... polls 0x30e0 bit0 until "GFX queue ... is ACTIVE"
```
(`FUN_805b22a0` first accesses `*(u64*)(queue+0x22)` = `queue+0x88` = the ring object; it also
sets `*(u32*)(queue+0x1a8) = gen`, `*(u8*)(queue+0xe1) = gen`.)

### Where the values live and how a kernel read gets them

The per-open `ctx` is `td->[0x2b8]->[0x38]->[+8]` (`FUN_806a4690`: `lVar1 =
curthread[0x2b8]; lVar1 = [lVar1+0x38]; *out = [lVar1+8]`). With an arbitrary kernel read:

* `softc = 0xffffffff83b809a0` (fixed, no KASLR dependence — it is BSS in the image). All the
  GPU VAs above are at `softc+0x38, +0x60, +0x88, +0xb0, +0x178, +0x1a0, +0x1c8`; the CPU VAs
  at `softc+0x28, +0x50, +0x78, +0xa0, +0x168, +0x190, +0x1b8`; the queue objects at
  `softc+0x1e0/0x1e8/0x1f0`.
* `*(u64*)(softc+0x41340)` = the owning ctx (set by `0x80888123`; see 11.4), or use the
  per-thread chain above. Then `*(u32*)ctx` = **vmid**, `*(u64*)(ctx+0x10)` = the pipe object
  (`= *0xffffffff83b80b80`), and `ctx+0x36c` = gen.
* The pipe object's ring object is at `pipe+0x88`; its ring CPU/GPU VAs are in the queue
  objects above (the pipe's own `+0x18/+0x20` triple is the `FUN_80e2c380` output for the
  "gfx pipe" object).

### Is the GPU VA base a fixed window?

No single fixed base:

* The **GVM window** per vmid is `0 .. 2^48` — `gvmsw_open` calls
  `FUN_80bf26d0(vmid, 0, 0x1000000000000, vmspace, ...)` and `start_va` must be 0.
* `0xc80000000` (returned by `0xc008811b`) is a **user VA** used for the debug areas
  (`gc_prepare_wfdebug_data_area` writes to `0xc80008000 + i*0x4000`, `0x8059a1d0`), not a GPU
  VA base.
* `0x2000000000` (the DMEM allocator's window, e.g. `0x2000428000`) is a **user VA / DMEM
  window**, not the GVM base.
* The actual GPU VAs of the kernel buffers are whatever `FUN_80b7f2e0` returned at attach; they
  must be read from the softc (above). They are **vmid 0** addresses, i.e. not usable as our IB
  (our vmid is ≥1).

## 11.3 Q3 — NOPs, the IB packet format, and what actually crashed

### The driver's NOP is `0x80000000`

The ring alignment filler `FUN_80cb3070` (`0x80cb3070`) is the authoritative answer:

```
void FUN_80cb3070(uint *dst, int n) {
    *dst = (n == 1) ? 0x80000000
                    : (0xc0001000 | ((n << 16) + 0x3ffe0000));   /* type-3 NOP block */
}
```
and the ring-wrapper filler in the ring allocator uses the same test
(`FUN_809d6840` at `0x809d692f..0x809d694c`: `cmp eax,2; jl -> mov ecx,0x80000000`).

* `0x80000000` = **packet type 2, 1 dword** — the driver's minimal NOP.
* `0xc0001000` = `PACKET3(0x10, 0)` = `IT_NOP` (type 3), also valid (it appears at
  `0x80cb3084` for the multi-dword case).
* `0x00000000` = type-0, register 0, count 0. No ring builder in the driver emits a zero dword
  as a NOP — every filler examined goes through `FUN_80cb3070` (`0x80cb3070`) or the ring
  allocator's copy of it (`0x809d692f`), which emit `0x80000000`. A zero dword is therefore not
  a dependable NOP for this CP and should not be used.

### IB packet format (both variants)

```
0xc0023f00:  { 0xc0023f00, addr_lo, addr_hi, (size_dwords) | 0x80000000 | (vmid << 24) }
             ^ FUN_80e22bb0 (0x80e22bb0) and FUN_80e23150 (0x80e23150)
0xc0023300:  { 0xc0023300, addr_lo, addr_hi, 5 }        ^ FUN_80e23890, hard-coded 5
```
`FUN_80e22bb0` builds the first form:
```
*local_40 = 0xc0023f00;
local_40[1] = (int)param_3;  local_40[2] = (int)(param_3>>32);
local_40[3] = param_5 << 0x18 | ((uint)(param_4 >> 2) & 0x3fffffff) | 0x80000000;
```
so the address is a **40-bit GPU VA** and the fourth dword is `size_in_dwords | valid |
vmid<<24`. `gc_insert_indirect_buffer` ORs `vmid<<56` into the qword at +8, i.e. into dw3 bits
24..27 — exactly the field the driver uses. The 0xc0023300 form with dw3 = 5 is what
`FUN_80e23890` emits for its "const IB" (the driver's `param_6 = 0x3000` size appears in
`param_2[3]` of the *content* packet, not in the IB descriptor).

**Your record `{0xc0023300, ib_lo, ib_hi, 5}` is byte-for-byte the driver's own template.**
So the descriptor was well-formed; the crash is not attributable to a malformed IB packet.

### What killed the process

The GPU VM fault interrupt handler is `FUN_80e5d320` (`0x80e5d320`, reached through the CFI thunk
at `0x8046e5e0`; registered for UTCL2, VMC and CP_GENERAL_PROT in `FUN_80e5d1e0` with
`"gpu vm interrupt handler. UTCL2/VMC/CP_GENERAL_PROT"`). It is **log-only**:

```
if (DAT_84030570) return;  DAT_84030570 = 1;      /* only the FIRST fault per boot */
(*param_1)++;                                      /* +0x00  seq  */
idx = param_1[0x101];                              /* +0x404 index */
if (idx < 0x20 && ((idx+1)&0x1f) != param_1[0x102]) {
    rec = param_1 + idx*8 + 1;                     /* +0x04 + idx*0x20, 4 x u64 */
    rec[0..3] = param_2[0..3];                     /* the fault info block */
    param_1[0x101] = (idx+1)&0x1f;
} else param_1[0x103]++;                           /* +0x40c overflow */
FUN_806f3410(DAT_83783970, &DAT_84030578);         /* wakeup */
```
It records and wakes; it does not signal anyone. No other code in the image references
`0xffffffff84030578` (only this handler). So the browser died from the **GPU reset / channel-loss
path** (the CP faulted on the IB fetch, the GPU channel was declared lost and the client was
torn down) — not from a kernel signal in the fault handler.

**Zero-risk post-mortem probe:** the fault record survives the process. With the kernel read
primitive, dump `0xffffffff84030570 .. 0xffffffff84030590` and
`0xffffffff84030600 .. 0xffffffff840307ff` and decode:
`+0x00 seq`, `+0x404 idx`, `+0x408 last`, `+0x40c overflow`, records at `+0x04 + i*0x20`
(four u64s). That should contain the faulting GPU VA and vmid (1) — a direct confirmation of the
model without another fault. Note `DAT_84030570` is set to 1 by the first fault and never
cleared, so only our crash is recorded.

### Could the zero IB content also be the cause?

It cannot be ruled out from the crash alone, but it is unlikely to be the primary cause because
(a) the descriptor matched the driver's template, and (b) the static model says the address is
unmapped. The clean discriminator, if you ever re-test: same address, but fill the stage page
with `0x80000000` (driver NOPs) and use the driver's `0xc0023f00` form with
`dw3 = 0x400 | 0x80000000` (0x1000 bytes). If it still dies → address (expected). If it survives
→ the address *was* translated and the content was the problem (which would falsify 11.1, so it
would be a major result).

`0xc0038000` decodes as `PACKET3(op = 0x80, count = 3)`: 3 payload dwords = a 64-bit value +
a flags word (`*(u64*)(p+1) = param_4; p[3] = ... | (param_6 & 0x7fff)`), used to stamp the
const/clearstate buffer. It is *content*, not an IB header; safe to reuse as a template inside
an IB, but it does not tell the CP to fetch anything.

## 11.4 Q4 — is `0x80888123` required before the ring is usable? **No.**

The rings are allocated and activated at **attach**, not per-open:

```
FUN_809288b0 (gc init)                         0x809288b0
   make_dev(...0666,"gc"); cdev->si_drv1 = &softc; bzero(softc,0x413e0)
   ...
   FUN_809282b0(&softc, 1);                    0x809282b0  (alloc all buffers + queues)
       ... FUN_80e2c380/480 for every buffer in the table of 11.2 ...
       FUN_805b2280(softc+0x1e0,1);            -> initializeRing(queue0)
       FUN_805b2280(softc+0x1e8,1);            -> initializeRing(queue1)
       FUN_805b2280(softc+0x1f0,1);            -> initializeRing(queue2)
       FUN_80e23150(queue, cpu, gpu);          -> submits an IB at the clearstate GPU VA
       FUN_80e23300(queue);                    -> submits a fixed packet
   FUN_8053b060(&softc);                        (sets up the 3 GC_SRB sleepqueues at +0xb0)
```
`initializeRing` programs `0x30e6/0x30e7` (base), `0x30e0` (activate) and polls until
`"... is ACTIVE"`. So the ring and its doorbell/queue registers exist before any process opens
the device.

`ctx+0x550` (set by `0x80888123`) is read by **nothing** in the submit path
(`gc_insert_indirect_buffer`, `FUN_805b2a20/2b60/2aa0` do not touch it). `0x80888123` is the
"start of day / take ownership" command: it sets `ctx+0x550=1`, `softc+0x41340=ctx`,
`ctx+0x5b4=1`, memcpy's the OUT-only (hence zeroed) 0x88-byte buffer into `ctx+0x4c8`
(`FUN_8059a010`), calls `gc_acq_cwsr_initialize` (`FUN_80e3cf50`: programs `0x30c0-0x30ca`
from `ctx+0x4e8/+0x4f0`; our value is 0 → `"Warning CWSR region is not defined yet"`), the
wfdebug helpers (`FUN_808e8780`, `FUN_804ab4a0`, both no-ops when `proc+0x4f8/+0x528/+0x538`
are 0), and the trap-handler setup `FUN_8059a050` → `FUN_8059a070(gen>=2, ctx)` which programs
trap registers from `ctx+0x4c8` (zeroed).

**Recommendation:** do **not** call `0x80888123` casually. Because the `_IOC` is OUT-only, the
0x88-byte config is always zero, so the command **zeroes `ctx+0x4c8..0x550`** (CWSR region VA,
size and the wfdebug/trap pointers) and reprograms trap/CWSR registers with zeros. It is not
needed for a submission and it destroys state the driver allocated at open.

And no, the crash was not an uninitialized ring/doorbell: the ring is global, active and used by
the kernel itself (clearstate submit in `FUN_809282b0`, `gc_acq_cwsr_initialize`, etc.) before
WebContent ever opens the device.

## 11.5 Q5 — is there a live ioctl that maps a user buffer into GPU VA space (or returns its GPU VA)?

**No, not in the gc live set.** Three candidates were checked:

### (a) `0xc0408121` → `FUN_80927850` → `FUN_807f6990`

`FUN_807f6990` (`0x807f6990`) takes `(ctx, kind, x, y, flag, desc)` and:
```
obj = kmem(0x98); bzero
iVar2 = y - 0x20 + (x + kind*4) * 8            ; a size/index, not an address
FUN_8092c870(ctx, iVar2, obj+0x10)             ; <- the "buffer"
bzero(obj+0x10->ptr, 0x1000)
obj[0]  = kind;  obj[1] = x;  obj[2] = y;  obj[3] = (flag==0)
obj[0xe]  = desc[0];   obj[0x10] = desc[1]     ; +0x38 / +0x40
obj[0x12] = desc_dw4;  obj[0x13] = desc_dw5    ; +0x48 / +0x4c
obj[0x14] = desc_dw6                            ; +0x50
obj[0x1a] = desc[4];   obj[0x16] = desc[5]     ; +0x68 / +0x58
obj[0x18] = log2(desc_dw6)                      ; size class, bounded by the long chain
... programs registers 0x30b8 + a static (reg,val) table 0x819572a0/0x81957380, 0xe0 bytes
```
and `FUN_8092c870` (`0x8092c870`) is the only thing that creates the "buffer":
```
lVar1 = (param_2 << 0xc) + (param_1 << 0x12) + _DAT_ffffffff83b80b40;
*param_3      = DAT_ffffffff83b80b30 + (param_1 << 0x12) + (param_2 << 0xc);  /* CPU VA */
param_3[1]    = 0x1000;
param_3[2]    = lVar1;                                                        /* GPU VA */
```
So the slot buffer is **carved out of a pre-mapped global pool** (`DAT_83b80b30` = CPU base,
`DAT_83b80b40` = GPU base, set up at attach), 0x1000 bytes, with **no user-supplied address at
all**. `desc[0..6]` are numeric state (kind/x/y/size class), not pointers; they are copied into
the object and later fed to the PM4 builder. No user buffer is mapped, no GPU VA is returned to
userland.

### (b) `0xc0188132` / `0xc0488131` (frame open) → `FUN_809276e0` / `FUN_80927690`

`FUN_809276e0` (`0x809276e0`): selects queue `ctx+0x10`/`+0x18` by `data[0]==4`, then
`if (0x104 < (u32)data[1]) return 0x16;` and calls `FUN_8096a780(queue, data[1],
*(u64*)(data+8))`. `FUN_8096a780` (`0x8096a780`, `"gc_frame_submit_internal"`) is a
**copyin of bounded descriptors**, not a mapping:
```
chunk = min(count, 0x20);
copyin(user_ptr, local, chunk * 0x10);          /* 16-byte records */
for each record: if (r[0] > 0xffff || r[1] > 0xfffff || r[2] > 1) return 0x16;
FUN_8096a9b0(queue, chunk, local)  /  FUN_8096aab0(...);
```
So `data+8` is a **user pointer to an array of 0x10-byte records** (fields ≤16 bits, ≤20 bits,
1 bit), not a GPU address. The close path is different but equivalent: `FUN_80927690`
(`0x80927690`) passes `data+4` to `FUN_8096a540` (`0x8096a540`), which `memcpy`s a 0x3c-byte
descriptor (`param_2+0x2c`, `param_2`, `param_2+0xc`) into ring packets — again kernel-buffer
data, never a user mapping.

### (c) the only `gbase_map`-into-a-user-vmid caller in the image is **ACM**, not gc

`findcall 0xffffffff80bf39f0` gives exactly: `0x805b6bea, 0x805b6c0c, 0x805b6c30, 0x805b6c55`
(all inside `FUN_805b69c0` = `sceAcvHwStartWave`, `0x805b69c0`), `0x80893be5`, and
`0x80bf73b2` (= `gbase_map_to_vmid0`, vmid 0). `sceAcvHwStartWave` does
`vmid = proc->p_vmspace->[0x1ec]; if (vmid < 0) gbase_gvmsw_open(vmspace); ... gbase_map(vmid,
pa, va, size, prot)` from a per-wave descriptor table — i.e. mapping *is* possible for the
calling process's vmid, but only through the ACM subsystem, never through gc. And
`FUN_80e2c380/480` (the gc buffer allocator) have **no** callers outside the gbase/gc init code
(`0x805b1f01/1f2e/1f52`, `0x8066e2a6/...`, `0x80928416...`), so the dmem allocator does not
produce GPU-mapped buffers either.

**Conclusion:** the gc submit path is live but structurally unusable for user memory until some
other component installs a vmid-1 mapping. The vmid-1 mapping primitives that exist
(`gbase_map` via ACM, and presumably dmem's `0xc030801e` / `mmap_dmem`) are separate and gated.

## 11.6 Q6 — re-ranked primitives and the next (non-faulting) probes

### Re-ranking

| rank | primitive | status after probe284 |
|---|---|---|
| 1 | **`0xc010812c` clearstate patch** | **Promoted.** Live, no GPU VA needed, cannot fault: writes user-chosen PM4 `SET_CONTEXT_REG` packets into the *global* clearstate IB buffer (`softc+0x28` cpu / `softc+0x38` gpu, 0x2000 bytes) and then **submits that IB in vmid 0** (`FUN_80e23030` → `FUN_80e22bb0(... vmid=0)`). Registers are context regs `0xa000..0xa3ff` (see below). Persistent — the patch is never restored. |
| 2 | `0xc0848119` subcmd `0x10001` | Unchanged mechanically, but **the control word carries our vmid** (`(vmid<<23)`), so if the LOD-report block translates addresses it will fault in vmid 1 exactly like the IB did. Only useful if the block treats the address as physical. Do not test before the fault-ring read. |
| 3 | `0xc0108102` submit | **Downgraded to "needs a vmid-1 mapping"**; unusable with a user VA, by design. Keep for the day a vmid-1 mapping appears (e.g. dmem `0xc030801e` if `cap62`/`proc[0x588]&0x10` is set, or ACM). |
| — | `d_mmap` BAR window | Dead: only page 0 (offset 0) maps (0xffffffff); no register block in that slice. |
| — | `0xc018810a` / `0xc020810c` | Still gated (`ebx==1` / `gen≤1`). |

### Why `0xc010812c` is the good one

`FUN_80802b50` (`0x80802b50`) is the patch writer. Per user 8-byte entry `{u32 reg_idx; u32
value}` it emits **one 3-dword packet** via `FUN_80cb2fb0` (`0x80cb2fb0`):

```
param_3[0] = 0xc0016900;              /* PACKET3(op = 0x69, count = 1) = SET_CONTEXT_REG */
param_3[1] = param_1 - 0xa000;        /* reg_idx, 0..0x3ff */
param_3[2] = param_2;                 /* value */
```
with `param_1 = (reg_idx | 0xa000)`, so the absolute context register is **0xA000 + reg_idx**,
`reg_idx < 0x400` (`FUN_80802b50`: `if (uVar5 < 0x400) FUN_80cb2fb0(uVar5 | 0xa000, value, dst)`).
The buffer is then: `[0xc0004a00] [0xc0012800,0x80000000] [our SET_CONTEXT_REG packets]
[0xc0004a00(3)] [padding]`, size `FUN_80802ad0(count) < 0x2000`. With
`FUN_80cb2ee0()=2, FUN_80cb2f60()=3, FUN_80cb2fd0()=3, FUN_80cb3050()=2, FUN_80cb3060()=8`
the size is `(((16 + 3*count) & ~7) * 4)`, so the binding limit is **count ≤ 677 (0x2a5)**,
not the ioctl's 0x400. Then
`FUN_80e23030` immediately does `FUN_80e22bb0(ring, softc+0x28, softc+0x38, size, 0)` → an IB
packet `{0xc0023f00, softc+0x38, 0, size/4 | 0x80000000}` and a ring doorbell. **The GPU
therefore executes our register writes in vmid 0, with no address we chose and no fetch fault.**

The 0xA000-0xA3FF context block is the graphics context register file: render-target and
depth/stencil base addresses live there (`CB_COLOR0_BASE` is the classic example at index
0xA318 on gfx9/10; `DB_Z_READ_BASE`/`DB_Z_WRITE_BASE` nearby). A write to them is inert until a
draw uses the context, but it is a real "user-chosen GPU state in the kernel's vmid" primitive,
and the patch is global and persistent, so it also poisons later submissions by other clients
(they execute their own draws with our stale context registers — in *their* vmid).

**Probe P7 (no fault, ordered):**
1. `ioctl(gc, 0xc010812c, {0,0,0})` → expect 0 (count 0: `FUN_80802ad0(0)` → 0 → immediate
   return 0). Confirms the gate (gen only) with no side effect.
2. `ioctl(gc, 0xc010812c, {&one, 1, 0})`, `one = {0, 0}` → patches context reg `0xa000` = 0 and
   submits the clearstate IB. Expect 0 and no crash. This is the proof that a sandbox process
   can put bytes into a **vmid-0** PM4 stream.
3. `one = {0x318, 0x41414141}` (`CB_COLOR0_BASE`-class) → same, no draw follows; expect 0. Only
   try to observe an effect if a draw path is reachable (`0xc0188132` frame open +
   `0xc0088133`/`0xc0488131` frame close are live; whether they produce a draw in our context is
   the open question). Do **not** patch DB/CB bases with a random value and then trigger a draw
   without having decided what you want it to write.
4. Never combine step 3 with a `0xc0108102` submit (that still faults).

`0xc010812c` gives no output and no readback of the context register file (the gc query ioctls
read *config* registers through BAR5), so the effect has to be observed indirectly (GPU state /
a draw / the next frame). That is the honest limitation.

**Probe P6 (zero risk, do this first):** dump the GPU VM fault ring
`0xffffffff84030570..0xffffffff84030780` (layout in 11.3) with the kernel read primitive. It
contains the faulting address and vmid from probe284 and settles Q1/Q3 without touching the GPU.

### What would still be needed for C1 to work

A vmid-1 (our vmid) GPU mapping plus CPU write access to the same pages. The candidates are the
dmem mapping commands (`0xc030801e` needs `unit==4 && (cap62 || proc[0x588]&0x10)`; `mmap_dmem`
is `EPERM` via `80811260`) — i.e. exactly the `dm em` lane, not gc. If `cap62` is ever set, the
sequence would be: `0xc0288011` to allocate DMEM → `0xc030801e` to map it at a chosen user VA
(which installs the GPU PTE via the dmem path) → write a `0xc0023f00` IB with
`dw3 = 0x400 | 0x80000000` and a page of `0x80000000` NOPs → `0xc0108102`. Until then, every IB
that names a user VA is guaranteed to fault, which is exactly what probe284 saw.


---

# 12. Correction pass: no kernel read — deterministic vmid-0 VAs, live leaks, and the VA-free path

**Correction to §11.2/§11.6:** the browser "arbitrary read" is a *userland* WebKit CSS/font ARW
in the renderer address space. It **cannot dereference kernel VAs**, so the advice "read
`softc+0x38/0x60/0xb0/…` to get the GPU VAs" is **not actionable** and is withdrawn. The only
kernel information available is what the `RTM_GET` leak puts in a user reply: kernel text
base/slide, stack canary, a kernel stack pointer, and a few `rtentry`/`ifp` heap pointers. There
is **no arbitrary kernel read and no kernel write**.

Everything below is therefore built from (a) statically computable vmid-0 GPU VAs, (b) live
leaks, or (c) operations that need no address at all. I also correct one allocation that §11.2
missed (four 0x42000 buffers at `softc+0xc8`, see 12.2), which shifts the `ddid`/`mqd`/`lod` VAs.

## 12.1 What is now impossible (be explicit)

* Reading `gc_softc` (`0xffffffff83b809a0`) → **no runtime GPU VA**, no PA, no ring wptr.
* Reading vmid-0's page table (`0x83dea5a8[0]` = the PT page) → **no PA of any GPU buffer**.
  A direct `PT base := PA_of_a_page_we_control` hijack is therefore *not* available: we can set
  the register, but we cannot compute the PA to put in it.
* Verifying a guessed GPU VA **without side effects**: any GPU access to an unmapped VA raises a
  UTCL2/VMC fault and (per probe284) the renderer dies. A guessed VA is a one-shot oracle.
* Reading the GPU VM fault ring (`0xffffffff84030578`) — that was also a kernel read.

What *is* available: `0xc010812c` (context-register writes in a vmid-0 IB, confirmed), the
frame-open raw-PM4 slot (§12.4), and the deterministic vmid-0 VA space (§12.2).

## 12.2 Q2 — is the vmid-0 GPU-VA allocator deterministic? **Yes: fixed base, first-fit, boot-order-only.**

### The allocator

`FUN_80b7f290` (`0x80b7f290`) is the **only** initialiser:

```
FUN_80b7f290(base, size):
    mtx_init(&DAT_83de4018, "gbase vmid0", 0, MTX_DEF)
    DAT_83de4020 = base          /* range start  */
    DAT_83de4028 = size          /* range length */
    DAT_83de4030 = 0             /* empty first-fit list */
```
and it is called from exactly one place:

```
0x80bf19f9  FUN_80b7f290(0xf800000000, 0x400000000)
```
inside `gbase_initialize` (`FUN_80bf15d0`), whose **only** caller is `0x80682e6b` — the GC attach
(`FUN_80682a50`). So the allocator's window is

```
GPU VA pool = [0xf800000000, 0xfc00000000)         (16 GiB, page-aligned base)
```

`FUN_80b7f3a0` (`0x80b7f3a0`) is a textbook first-fit over that list: `start = align_up(base,
align)` for the empty list, otherwise `start = align_up(prev_end, align)`, then walk
`{start,size,next,prev}` nodes and take the first gap with `end+size <= base+size`; nodes are
`uma_zalloc(0x28)` and never shrink except on explicit unmap. `FUN_80b7f2e0` wraps it with
`DAT_83de4018`.

### The GC boot sequence is the only boot user of the pool

All 15 call sites of `gbase_map_to_vmid0` (`0x80bf72f0`) were classified:

| site | when | subsystem |
|---|---|---|
| `0x80682f1a` | **boot, GC attach** | `cayman_alloc_system_memory`, 0x44000 |
| `0x80e2c4ae`, `0x80e2c513`, `0x80e2c56e` | **boot, GC init** | the three `FUN_80e2c480/540` mappers |
| `0x805f6265` | runtime | `dce_scanin_gl_bufmgr_map_memory` (dce ioctl) |
| `0x80893d66/bda/e17/ec6` | runtime | 0x80892aba caller (device open path) |
| `0x80ccce73/d013/d0b5/fe0b` | runtime | orphan function `0x80cccc70` (no static callers) |
| `0x80cef63d` | runtime | dce (caller `0x808a0301` = dce open) |
| `0x80e41fbc` | runtime | dbggc (caller `0x8054787e` = dbggc open) |

Every non-GC mapper is reached from a device **open**/ioctl, i.e. after boot and only if a
process uses that device. The gc buffer mapper `FUN_80e2c380/480/540` has no callers outside the
gbase/gc init code. Therefore at boot the pool is touched only by the GC attach, in program order:

### Exact allocation order and predicted VAs (S = 0)

`FUN_80e2c380` rounds every request up to `max(size, 0x4000)` and `FUN_80e2c480/540` map with
`align = 0x1000` (`FUN_80e2c480`: `FUN_80bf72f0(pa, size, 0x1000, 0x161, &gpu_va)`;
`FUN_80e2c540`: same with prot `0x121`). All sizes are multiples of 0x1000, so there is **no
padding**.

| # | request | mapped size | GPU VA | consumer |
|---:|---:|---:|---|---|
| 1 | 0x44000 | 0x44000 | **0xf800000000** | `cayman_alloc_system_memory` (device sysmem, `puVar10[0x23]`) |
| 2 | 0x200000 | 0x200000 | **0xf800044000** | queue0 ring (`FUN_805b1e30(0,0,…)` → obj+0x20) |
| 3 | 0x4000 | 0x4000 | 0xf800244000 | queue0 obj+0x48 |
| 4 | 0x4000 | 0x4000 | 0xf800248000 | queue0 obj+0x70 |
| 5 | 0x80000 | 0x80000 | **0xf80024c000** | queue1 ring |
| 6 | 0x4000 | 0x4000 | 0xf8002cc000 | queue1 obj+0x48 |
| 7 | 0x4000 | 0x4000 | 0xf8002d0000 | queue1 obj+0x70 |
| 8 | 0x80000 | 0x80000 | **0xf8002d4000** | queue2 ring |
| 9 | 0x4000 | 0x4000 | 0xf800354000 | queue2 obj+0x48 |
| 10 | 0x4000 | 0x4000 | 0xf800358000 | queue2 obj+0x70 |
| 11 | 0x2000 | **0x4000** | **0xf80035c000** | **clearstate IB buffer** (`softc+0x28`/`+0x38`) |
| 12 | 0x1000 | **0x4000** | **0xf800360000** | writeback space (`softc+0x50`/`+0x60`) |
| 13 | 0x1000 | **0x4000** | **0xf800364000** | eop dst area (`softc+0x78`/`+0x88`) |
| 14 | 0x56000 | 0x56000 | **0xf800368000** | const backup / GC_SRB (`softc+0xa0`/`+0xb0`; 3 rings at +0/+0x1c000/+0x38000) |
| 15 | 0x42000 | 0x42000 | **0xf8003be000** | `softc+0xc8` desc 0 (`FUN_8066e290`) |
| 16 | 0x42000 | 0x42000 | **0xf800400000** | `softc+0xf0` desc 1 |
| 17 | 0x42000 | 0x42000 | **0xf800442000** | `softc+0x120` desc 2 |
| 18 | 0x42000 | 0x42000 | **0xf800484000** | `softc+0x148` desc 3 |
| 19 | 0x8000 | 0x8000 | **0xf8004c6000** | ddidring_hp3d (`softc+0x168`/`+0x178`) |
| 20 | 0xc0000 | 0xc0000 | **0xf8004ce000** | mqd_chunk (`softc+0x190`/`+0x1a0`) |
| 21 | 0x4000 | 0x4000 | **0xf80058e000** | lod stats buffer (`softc+0x1b8`/`+0x1c8`) |

**Predicted clearstate GPU VA = `0xf80035c000`.** Ring0/1/2 = `0xf800044000` /
`0xf80024c000` / `0xf8002d4000`.

Correction to §11.2: the `0x56000` buffer at `softc+0xa0` is the "const backup area" (the error
string for that allocation is `"Error. can't alloc const backup area."`), and there are **four
additional 0x42000 buffers** at `softc+0xc8/+0xf0/+0x120/+0x148` allocated by `FUN_8066e290`
(`0x8066e290`), which `FUN_809282b0` calls between the 0x56000 and the 0x8000 allocation. This
moves `ddid`/`mqd`/`lod` by 0x108000 versus §11.2's table. All descriptors are still
`{+0x00 cpu, +0x08 size, +0x10 gpu}` and all are mapped **vmid 0**.

### Assumption and how it can be wrong

S = 0 holds if the GC attach's own allocations precede every other pool user. Evidence: the pool
is initialised *inside* the GC attach and every other mapper is a runtime open path. Residual
risk: the orphan function `0x80cccc70` (0x80892aba caller) has no static callers; if it is invoked
at boot through a callback it would shift the GC VAs. **If any pre-GC allocation exists, every VA
in the table shifts by the same fixed `S`** (S a multiple of 0x1000); the *deltas* remain exact.
There is no randomness: the sequence is fixed per firmware boot.

## 12.3 Q3 — does any live ioctl leak a vmid-0 GPU VA? **No — with one write+read oracle.**

Checked every live command that returns data:

| cmd | returns | vmid-0 VA? |
|---|---|---|
| `0x40108129` | `data[0] = (reg2278 << 40) \| (reg226e << 8)`, `data[8] = reg2262 << 2` | **reg 0x2278/0x226e/0x2262 are the "TF ring" base/size** (globals, set by the driver or by `0x80048128`). Not a driver buffer VA — unless the driver/game has set it, in which case it *is* a GPU address in the caller's vmid. Worth reading once. |
| `0x80048128` | `{u64 addr; u32 size; u32 pad}` → `0x2278 = addr>>40`, `0x226e = (addr>>8)`, `0x2262 = size>>2` | **writable by us, live** (`ebx==0 && gen ok`) → a *read-back oracle* for those regs with known encoding |
| `0xc008811b` | `0xc80000000` (user VA) + clears the PTE at that VA | no (it is a user VA, and the PA is not returned) |
| `0xc0048115` | `softc+0x41164` (counter), then clears it | no |
| `0xc0048113` | `softc+0x41160 / 0x412dc / 0x412e0 / 0x412e4` flags | no |
| `0xc004812e` | `(ctx[0xc]!=0) \| …<<16 \| 0x20000` flags | no |
| `0xc010810b` | constants `0x1000000010` | no |
| `0xc010811c` | (query) writes into the resource object; returns only `0`/error | no |
| `0xc0048125`, `0xc0108139` | label/counter + timestamp | no |
| `0xc008812d` | `FUN_80ec3ed0` word at `data+4` (queue state) | no |
| `0x4004812b/35` | config regs `0x226c`/`0x203a` (sizes/status) | no |

`0x40108129` is the only command that can return a *GPU address*, and only the TF-ring register
value (which is 0 unless someone set it). So: **no leak of a driver-owned GPU VA.** The
`0xc0288011` DMEM address (`0x2000428000` class) remains the only other "address" leak, and it is
the strongest candidate for a **physical** address (see 12.5).

## 12.4 Q4/Q6 — the shortest path from `0xc010812c` to a vmid-0 write, without a kernel read

### First, reconfirm what `0xc010812c` cannot do (§11 Q1 closed)

* `FUN_80e23300` = `gc_pm4_setbase` (`"gc_pm4_setbase"`): `0xc0001100` masked to
  `0xc0021100` = `PACKET3(SET_BASE, 2)` with `base_index = 3` and an address built from
  `0x0000c000/0x0000c000` — a base-address register write, **not** a draw/clear/EOP/release.
* `FUN_80cb2e60(2/3, …)` emits `0xc0004a00` = `PACKET3(0x4a, 0)` = **`PREAMBLE_CNTL`** with
  `base_index << 28`: `2` = `PREAMBLE_BEGIN_CLEAR_STATE`, `3` = `PREAMBLE_END_CLEAR_STATE`.
  It brackets the register writes; it is **not** a memory operation.
* Therefore the clearstate IB performs *only* our `SET_CONTEXT_REG` writes and cannot write
  memory by itself. Confirmed by hardware: the 0xA318 write was inert.

### The new lever: the frame-open raw-PM4 slot (`0xc0488131`)

`0xc0488131` → `FUN_80927690(ctx, data)` → `FUN_8096a540(queue, data+4, ctx->vmid, …)`. In the normal branch
(`queue+0xd1 == 0`) it calls

```
FUN_8096ad90(queue, dst, user=data+8, vmid=ctx->vmid, 0):
    off = FUN_805b12d0(queue, dst, 0)
    memcpy(dst+off1, user+0x2c, 0x10);  dst[off1+0xc] |= (vmid&0xf)<<24     /* IB #1 */
    memcpy(dst+off2, user+0x00, 0x0c);                                      /* 3 raw dwords */
    memcpy(dst+off3, user+0x0c, 0x10);  dst[off3+0xc] |= (vmid&0xf)<<24     /* IB #2 */
    dst[off4..] = 0x80000000 x4  (or a driver IB if queue+0xd8 != 0)
```
(the emu branch `queue+0xd1 == 1`, `FUN_8096a540` itself, uses the same three groups at
`dst+0`, `dst+0x10`, `dst+0x1c` and forces `dw3 = (v & 0xfffff) | 0x01000000`).

So a single call puts **11 dwords into the vmid-0 ring**: `[IB1 4dw][3 raw dwords][IB2 4dw]`,
with two forced dwords (ring index 3 from IB1, index 10 from IB2) OR-ed with `vmid<<24` (normal) or
forced to `(v&0xfffff)|0x01000000` (emu). `user = data+4`, so:
`raw3 = data[4..0x0f]` (`data[4],data[8],data[0xc]`), `IB2 = data[0x10..0x1f]`, `IB1 =
data[0x30..0x3f]`; forced dwords are user offsets `data+0x3c` (IB1 dw3) and `data+0x1c` (IB2 dw3).
`data[0x44]` is a flag: if non-zero, one extra IB is submitted from `data+0x20` (set it to 0).

Shape the stream so the two forced dwords are harmless and the middle 3 dwords are one packet:
```
idx0 = 0x80000000              (type-2 NOP)
idx1 = 0x80000000              (type-2 NOP)
idx2 = 0xc0011000              (PACKET3_NOP, count 1)  -> absorbs idx3
idx3 = FORCED                  (NOP payload, ignored)
idx4 = 0xc0026800              (PACKET3_SET_CONFIG_REG, count 2 = offset + 1 value)
idx5 = reg_idx - 0x2000        (config-register dword offset; CONFIG_REG_BASE=0x2000)
idx6 = value                   (32-bit)
idx7 = 0xc0031000              (PACKET3_NOP, count 3)  -> absorbs idx8..idx10
idx8..idx10 = anything (idx10 FORCED, ignored)
```
This yields **one fully controlled 32-bit config-register write per `0xc0488131` call**, and it
can be repeated; consecutive calls append 11-dword blocks to the ring, so longer packets can be
assembled too.

**Frame state machine (must be respected).** `FUN_8096a540` starts with
`if (*(char*)(queue+0xd0) != 0) return 1;` then sets `queue+0xd0 = 1` — i.e. it only injects when
the queue is *closed*, and leaves it open. The matching close is `0xc0088133` →
`FUN_8096ac00` ("frame_close_emu"), which clears `0xd0` and emits `0xc0008b00` EVENT_WRITE
packets (or drains a scheduler queue if `queue+0xd8 != 0`, which can block). So: **one injection
per open/close pair**, and the first proof should use a single open (no close) to avoid the
close path entirely.

**Do not pass an extra IB.** `data[0x44] != 0` makes the handler call
`FUN_8096a9b0(queue, 1, *(u64*)(data+0x20))`, which submits an IB **tagged with our vmid** from a
user VA — that faults exactly like probe284. Set `data[0x44] = 0`.

Gate for `0xc0488131` (`0x80925b0b`): `*data == 4` selects pipe1 (`ctx+0x18`), otherwise pipe0
(`ctx+0x10`); then `FUN_80ec3f90(queue)` must pass (or `FUN_80ec3fd0` after the `ctx+0x34` /
`ctx+0x10` compare), then `sx_xlock(softc+8)` and `gen ∈ {2,3}` at `0x80925e69`.

**Why a *config* write matters (there is no context register with a memory side effect):** in
`0xA000..0xA3FF` everything is state consumed by a draw (CB/DB/VGT/PA/TA bases, clear words,
GDS_OA_ADDRESS, streamout bases); none has an immediate DMA/flush/interrupt action. The
immediate-effect registers live in **config** space: the per-vmid page-table base
`0x28eb+2·vmid` (written by `_gbase_set_context_base_addr_reg`, `0x80bffb10`), the per-vmid VA
window `0x290b/0x292b+2·vmid` (`_gbase_set_context_va_space`, `0x80bffc50`), and the GMC
aperture/FB registers around byte `0xa5ac`/`0xa600` (`FB_OFFSET`/`FB_LOCATION`, read by
`gbase_initialize`).

### The three possible bridges, in order of value

**(A) Compute the VA, write a kernel GPU buffer.** With §12.2 the clearstate (`0xf80035c000`),
the rings (`0xf800044000`…), the const-backup area (`0xf800368000`) and the MQD
(`0xf8004ce000`) are known VAs. A `PACKET3_WRITE_DATA` addressed at any of them (via the raw
slot) is a **GPU write into kernel-owned GPU memory**, no PA needed. The most interesting target
is the **MQD** (`mqd_chunk`, 0xc0000): the hardware queue descriptor holds the queue's ring base
and vmid; rewriting it could repoint the kernel's queue. It is a real kernel-memory corruption
(of GPU structures) but it does **not** by itself reach CPU memory, because every field it
controls is a GPU VA.

**(B) Program the GMC system aperture.** If a config write can set
`MC_VM_SYSTEM_APERTURE_LOW_ADDR/HIGH_ADDR` (byte offsets near `0x9fxx`; the driver's only direct
GMC reads are `FB_LOCATION` at `0xa600` and `FB_OFFSET` at `0xa5ac`, indices `0x2980`/`0x296b`),
making the aperture identity over low physical memory, then **GPU VA = PA** and a `WRITE_DATA`
to a low PA is a direct physical write. The kernel's physical load address is likely fixed
(the RTM leak gives the *virtual* base, not the physical one), so this is the most likely route
to a CPU kernel write. Needs the exact aperture register indices (not in this image's driver code
— the driver relies on firmware defaults), so it is a hardware-empirical step.

**(C) PT hijack with a known PA.** Point vmid-1's PT base (`0x28ed`/`0x28ee`) at a fake page
table. Requires (i) a PA we know and (ii) the ability to write the fake PT's bytes there. The only
known-PA candidate is the **DMEM allocation** (`0xc0288011` → `0x2000428000` class): on
PS4/PS5 `sceKernelAllocateDirectMemory` returns a *physical* address [H], and DMEM is the GPU's
"direct memory" pool, so it may also be GPU-accessible (identity/aperture) — if so, we can write
the fake PT into it with `WRITE_DATA` and use its address as the PT base. The PT-base value is
`(pa & ~0x3f) | 5` (`_gbase_set_context_base_addr_reg`); the PTE format is written by
`FUN_80bfd660` (`gbase_map_2`), and the "not-present" fill is `0x40000000000000`
(`FUN_80bf26d0`). This is the cleanest full-physical-R/W chain **if** DMEM addresses are PAs and
are GPU-reachable.

### Explicitly impossible now
A direct `SET_CONFIG_REG 0x28ed = <our page>` is impossible because we cannot compute the PA
of any page whose bytes we control (no kernel read, and the GPU buffers' PAs come from
`kmem_alloc_contig`). The PT-base path therefore needs bridge (B) or (C) first.

## 12.5 Next hardware probes (ordered, cheapest/safest first)

1. **P8 — TF-ring write/read oracle (no GPU work, reversible).**
   `ioctl(gc, 0x80048128, {u64 A; u32 size; u32 0})` then `ioctl(gc, 0x40108129, out16)`.
   The exact split (`0x2278 = A>>40`, `0x226e = (A>>8)&0xffffffff`, `0x2262 = size>>2`; read-back
   `(r2278<<40)|(r226e<<8)`, `r2262<<2`) means a 40-bit address round-trips. This proves the live
   pair and gives a *config-register read-back channel* without any GPU submission.
2. **P9 — ring→config-register write (the pivot; low risk).**
   One `ioctl(gc, 0xc0488131, buf)` with the 11-dword shaping of §12.4:
   `data[0x44]=0`, `data[0x30..0x3b]` = IB1 (`0x80000000, 0x80000000, 0xc0011000` at the three
   dwords before the forced one), `data[0x3c]` = forced (anything), `data[4]=0xc0026800`,
   `data[8]=0x278` (`0x2278-0x2000`), `data[0xc]=value`, `data[0x10]=0xc0031000` (NOP absorbing
   `0x14..0x1c`), `data[0x14..0x1c]` = anything.
   Then read back with `0x40108129`. If it changes, the ring writes config registers in vmid 0.
   Nothing is fetched from memory, so a failure should be a gate/`EINVAL`, not a fault.
   Note: after this call `queue+0xd0 == 1`; use a fresh boot (or `0xc0088133`) before repeating.
3. **P9b — negative control for the same**, writing `0x226c` (the register `0x4004812b` reads)
   with `current|1`, read back, restore. Confirms the offset/size semantics of SET_CONFIG_REG.
4. **P10 — computed-VA probe (one-shot, kills the renderer on failure).**
   Only after P9: `PACKET3_WRITE_DATA` (or `EVENT_WRITE_EOP`) to the predicted **ring**
   `0xf800044000` with a NOP payload, shaped as in §12.4 (a WRITE_DATA needs 5 dwords: header,
   control, addr_lo, addr_hi(f = forced idx3, low 8 bits 0), data). If the renderer survives, the
   computed VA is correct and we have a GPU→kernel-buffer write. If it dies, S ≠ 0 (or the
   prediction is wrong) — then stop; no further guessing without a new oracle.
5. **P11 — DMEM address reachability (non-destructive if a read form is used).**
   `0xc0288011` → record the DMEM address D. Then attempt a GPU *read* of D (e.g.
   `PACKET3_COPY_DATA` from memory D to a config register readable via `0x40108129`). If the read
   returns the DMEM contents, D is GPU-reachable and (if it is a PA) bridge (C) is open.
6. **P12 — only after P9+P11:** fake PT in DMEM, then `SET_CONFIG_REG 0x28ed/0x28ee` and the VA
   window `0x290d/0x292d/0x290e/0x292e`, then submit an IB in vmid 1 (`0xc0108102`) to a fake-mapped
   VA. This is the point where a physical R/W primitive exists.

**Do not:** submit anything at a *guessed* GPU VA before P9/P10 (a fault kills the renderer and
sets the one-shot fault latch `DAT_84030570`); or call `0x80888123` (it zeroes `ctx+0x4c8..0x550`,
§11.4).

## 12.6 Bottom line

* Without a kernel read, the **only** usable coordinate system is the deterministic vmid-0 GPU VA
  pool: `[0xf800000000, 0xfc00000000)`, first-fit, GC attach allocations in a fixed order, so
  **clearstate = `0xf80035c000`**, rings at `0xf800044000/0xf80024c000/0xf8002d4000`, MQD at
  `0xf8004ce000` (all subject to a single unknown shift `S`, believed 0).
* The confirmed `0xc010812c` primitive alone cannot write memory (the clearstate trailer is
  `PREAMBLE_END_CLEAR_STATE`, the fixed packet is `SET_BASE`). The missing piece is a **packet
  with a memory address**, and that is available from the *frame-open* raw slot (`0xc0488131`),
  which puts 3 fully user-controlled dwords into the vmid-0 ring per call.
* Shortest credible route: raw slot → `SET_CONFIG_REG` (proven via the `0x80048128`/`0x40108129`
  oracle) → either the GMC system aperture (GPU VA = PA) or, if the DMEM address is a physical
  and GPU-reachable address, a fake page table at that known PA with vmid-1's PT base pointed at
  it. Both give a physical write; neither needs a kernel read.


## 13. GMC aperture register map (pivot, 2026-12-03)

AMD gfx10.3 (`gc_10_3_0_offset.h`) relative offsets + PS5 block base
`0x1284` = absolute GC index used by `FUN_80bf1e50`/`FUN_80bf2cb0`
(`((u32*)BAR5)[reg]`). Base is pinned by two independent matches:

```
GCMC_VM_FB_LOCATION_BASE 0x16fc + 0x1284 = 0x2980  (audit read)
GCMC_VM_FB_OFFSET        0x16e7 + 0x1284 = 0x296b  (audit read)
```

| AMD offset | PS5 index | name |
|---:|---:|---|
| 0x16e7 | 0x296b | GCMC_VM_FB_OFFSET |
| 0x16e8/9 | 0x296c/d | GCMC_VM_SYSTEM_APERTURE_DEFAULT_ADDR_LSB/MSB |
| 0x16f0/1/2 | 0x2974/5/6 | GCMC_VM_LOCAL_HBM_ADDRESS_LOCK/START/END (attach writes 1/0/1) |
| 0x16fc | 0x2980 | GCMC_VM_FB_LOCATION_BASE |
| 0x16fd | 0x2981 | GCMC_VM_FB_LOCATION_TOP |
| 0x16fe | 0x2982 | GCMC_VM_AGP_TOP |
| 0x16ff | 0x2983 | GCMC_VM_AGP_BOT |
| 0x1700 | 0x2984 | GCMC_VM_AGP_BASE |
| **0x1701** | **0x2985** | **GCMC_VM_SYSTEM_APERTURE_LOW_ADDR** |
| **0x1702** | **0x2986** | **GCMC_VM_SYSTEM_APERTURE_HIGH_ADDR** |
| 0x1703 | 0x2987 | GCMC_VM_MX_L1_TLB_CNTL |

AMD `gfxhub_v2_0_init_system_aperture_regs` programs:
`APERTURE_LOW = vram_start >> 18`, `APERTURE_HIGH = vram_end >> 18`;
AGP disabled (BASE=0, TOP=0, BOT=0xFFFFFF); FB_LOCATION_BASE<<24 = fb base,
FB_OFFSET<<24.

The frame-open raw slot (`0xc0488131`, §12.4) emits one `SET_CONFIG_REG`
(`0xc0026800`) per call with offset = `index - 0x2000`, so it can write:

- `0x985` -> SYSTEM_APERTURE_LOW_ADDR  (0x2985)
- `0x986` -> SYSTEM_APERTURE_HIGH_ADDR (0x2986)

This is the config-register lever that bridge (B) needs. Blockers before a
hardware test: (1) no general config-register READ, so aperture writes are
blind; (2) the frame-open PM4 executes in vmid 0, so a following WRITE_DATA can
only target vmid-0 GPU VAs (kernel GPU buffers) unless the aperture makes the
translation identity for a chosen physical range; (3) testing needs a good
WebKit boot (CAL lottery) and a bad aperture value can wedge the GPU/console.

### 13.1 PM4 count convention (corrected) + COPY_DATA readback

The PS5 packet count is **n = packet_length - 2**, confirmed from the kernel's
own `SET_CONFIG_REG` builder `FUN_80b737b0` (`0x80b737b0`):

```
add edi, 0xffffe000                 ; offset = reg - 0x2000
mov dword ptr [rdx],  0xc0016800    ; header, n = 3 - 2 = 1
mov dword ptr [rdx+4], edi          ; offset
mov dword ptr [rdx+8], esi          ; value
```

So a single `SET_CONFIG_REG` is `{0xc0016800, offset, value}`, **not** the
`0xc0026800` used in the earlier P9 sketch (that would read a 4th dword).
`SET_CONTEXT_REG` matches: `{0xc0016900, reg, value}`.

`COPY_DATA` (op 0x40) register->register, 32-bit, 6 dwords => header
`0xc0044000` (n=4), control 0 (SRC_SEL=0/DST_SEL=0 = MEM_MAPPED_REGISTER),
`{hdr, 0, src_reg, 0, dst_reg, 0}`. Copying a GMC register into `0x226e` makes
it readable through the existing `0x40108129` oracle:

```
A = (r2278<<40) | (r226e<<8);  value = (A >> 8) & 0xffffffff
```

This is the config-register READ that de-risks the aperture programming.
`probe291` implements it for `GCMC_VM_SYSTEM_APERTURE_LOW_ADDR` (0x2985).
Frame-open layout: IB1=NOP,NOP,NOP(1); idx4=NOP; idx5..10=COPY_DATA; the forced
IB2 dw3 lands on DW5 (dst addr high), ignored for a register destination.

## 14. PT-base write + TLB flush (post-CAL chain)

`_gbase_set_context_base_addr_reg` `0x80bffb10(hub, vmid, pa)`:
- hub 0: regs `0x28eb`(lo)/`0x28ec`(hi) `+ 2*vmid`; hub 1: `0x1a72b`/`0x1a72c`.
- value = `(pa & ~0x3f) | 5`; hi = `pa >> 32`. Matches probe293 readback.

TLB flush `0x80bffe80(hub, vmid)`:
- reg index `0x2890` (hub 0) or `0x1a6d0` (hub 1);
  `v = RREG(reg); btr v, vmid; WREG(reg, v)` (read-modify-write per-vmid bit).
- `0x2890` is in the `SET_CONFIG_REG` range (0x2000..0x2c00), so reachable
  from the frame-open.

Post-CAL chain to map the renderer into vmid0's GPU space:
1. frame SET_CONFIG_REG `0x28ed = (0x64de0000 & ~0x3f)|5 = 0x64de0005`.
2. frame SET_CONFIG_REG `0x2890` per-vmid flush bit for vmid1
   (exact set/clear value still to confirm from the caller sequence).
3. `0xc0108102` submit an IB in vmid1 whose record address is a vmid0-mapped
   GPU VA (e.g. clearstate `0xf80035c000`), content safe (clearstate PM4/NOPs).

This is gated only by a good WebKit boot (CAL). TLB flush may be optional first
test; add if the IB faults.
