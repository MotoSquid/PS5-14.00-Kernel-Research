# GPU → CPU bridge audit — PS5 14.00 (J03984597) / 14.22 cross-check

**Date:** 2026-12-07
**Target:** `dump/kernel_1400/kernel_1400.elf` (text VA→file = `VA − 0xffffffff80200000`;
LOADs: `0xffffffff80210000` @ `0x10000` filesz `0xce0000`, `0xffffffff80ef0000` @ `0xcf0000`,
`0xffffffff81c95000` @ `0x1a95000`). Cross-check `dump/kernel.elf` (14.22, J04018345).
**Method:** capstone 5.0.7 on raw bytes; VA/byte citations inline. Hardware facts from
probes 282/283/285/291-314/319-356/437-456/467-501 are treated as ground truth only where the
prior records give a measured value.
**Scope:** read-only. This file is the only artifact produced.

Confidence tags: **[C]** verified at instruction level in this pass; **[X]** confirmed on
hardware in the cited probe; **[I]** inference from code + hardware; **[H]** hypothesis.

---

## 0. Verdict (short)

**The CPU bridge exists, and it is the GMC *system aperture*: inside
`[LOW<<18, HIGH<<18)` a GPU VA is translated 1:1 to the same host physical address.** The
kernel's own GMC init opens exactly that window over all of DRAM (`LOW=0`, `HIGH=0x22000`
= 34 GiB) and then closes it (`LOW=1`, `HIGH=0`) — `0xffffffff80bf7e60 … 0xffffffff80bf7f41`
**[C]**, identical in 14.22 **[C]**. The driver programs these two registers only from BAR5
MMIO at attach, never from a ring; but the register is reachable from WebContent's ring through
`PACKET3_COPY_DATA` register→register, which is **not** covered by the `WRITE_DATA dst_sel=0` /
`SET_CONFIG_REG` filter (probe447 **[X]**).

So the missing primitive is not missing: `COPY_DATA mem→reg → 0x2985/0x2986` + an identity
window + `WRITE_DATA dst_sel=2` = **GPU write to an arbitrary host PA**. The reason the campaign
does not have it is operational, not architectural: all three runtime activations (probe453,
455, 456) wedged the console during/after activation, before any demonstrated data access
**[X]**. There is no instruction-level fault
handler for this (the GPU VM handler is log-only), so the crash is GPU/global state, not a
kernel-code gate.

Every *other* PM4 path is structurally vmid-translated, and the vmid-0 page table maps **only**
GC `kmem_alloc_contig` buffers, never a CPU page, page table, or the kernel image (§1) **[C]**.
The two remaining non-global mechanisms are the per-context identity aperture (vmid 1) and a
vmid-1 PT-base clone (§3.2/§3.3); both are register-value problems, and the prior
"context-1 identity is closed" conclusion is **not** established because the prior probes wrote
the wrong aperture registers (§3.2) **[I]**.

**Net:** architecturally open (one global register pair + one 4-byte data write), operationally
unproven and console-fatal in 3/3 attempts. The single highest-value untested variant is a
256 KiB identity window placed on the vmid-0 page-table arena (`0x64dc0000 – 0x64e00000`),
which does not overlap any known GPU VA (§5).

---

## 1. The vmid-0 / vmid-1 address-space model, re-derived

### 1.1 The page table is real, per-vmid, and in system memory

`gbase_alloc_vm_space_internal` (`0xffffffff80bf26d0`) is the only creator of a vmid address
space. For a fresh vmid it:

* allocates a **0x1000-byte root table** with `kmem_alloc_contig(0x1000, 0x102, 0, -1, 0x2000)`
  (`0xffffffff80bf2750…0xffffffff80bf277b`), keeps the VA at `rec+0x28` and the **PA at
  `rec+0x30`**, the VA again at `rec+0x38`;
* fills all 0x200 qwords with `0x40000000000000`
  (`0xffffffff80bf27a6: movabs rdx,0x40000000000000` / `0xffffffff80bf27c0: mov [r14+rcx*8],rdx`,
  loop to `ecx==0x200`) — this is the **not-present fill**;
* programs the GPU with `_gbase_set_context_base_addr_reg(hub, vmid, PA)` for hub 0 and hub 1
  (`0xffffffff80bf290e`, `0xffffffff80bf291e`) **only when the class argument `r8d == 2`**
  (`0xffffffff80bf28f4: cmp r14d,2; jne 0xffffffff80bf2a1d`), and `_gbase_set_context_va_space`
  likewise.

`_gbase_set_context_base_addr_reg` (`0xffffffff80bffb10`) **[C]**:

```
hub0: regs 0x28eb (lo) / 0x28ec (hi) + 2*vmid      hub1: 0x1a72b / 0x1a72c + 2*vmid
value_lo = (pa & ~0x3f) | 5          ; 0x80bffb4c and rax,0xffffffffc0; 0x80bffb69 lea r12d,[rbx+5]
value_hi = (pa >> 32) & ~1           ; 0x80bffbb2 shr rbx,0x20; 0x80bffbbc and r12d,0xfffffffe
```

`_gbase_set_context_va_space` (`0xffffffff80bffc50`) **[C]**:

```
hub0 start: 0x290b (lo) / 0x290c (hi) + 2*vmid      end: 0x292b (lo) / 0x292c (hi) + 2*vmid
lo = addr >> 12 (32 bits)    hi = addr >> 44 (20 bits)   ; 0x80bffccb shr r12,0xc / 0x80bffd31 shr rbx,0x2c
```

`_gbase_set_context_base_addr_reg`'s value form `(pa & ~0x3f) | 5` matches the hardware
read-back `0x64de0005` **[X, probe293]**, so the PT root for vmid 0 is at **host PA
`0x64de0000`**; vmid2 = `0x64de8000`, vmid3 = `0x64dec000`, and **vmid1 reads `0x5`** (PA 0,
i.e. never programmed) **[X, probe293]**. Note the consequence: `gbase_gvmsw_open` did allocate
vmid1's root table (the record PA exists) but, for the WebContent vmid class, did **not** program
the GPU register. The class dispatch at `0xffffffff80bf982c` (`mov r13d,1`) leaves the
`param_5` byte at `[rbp-0x3c]` = 0, and `gbase_alloc_vm_space_internal` only programs the PT/VA
registers when `r8d == 2` (`0xffffffff80bf28f4: cmp r14d,2; jne 0xffffffff80bf2a1d`) — so the
`0x28ed = 5` read-back is exactly what this code predicts. **[C]**

### 1.2 PTE encoding and what a leaf can say

`gbase_map_2` (`0xffffffff80bfd660`) walks/creates the table and writes leaves. The two leaf
stores are:

```
4 KiB leaf:  [rsi + r13*8] = (addr & 0xfffffff000) | flags       ; 0x80bfdcf1 and r10,r11
                                                               ; 0x80bfdcfa mov [rax+r12*8],r10
2 MiB leaf:  [rax]         = (addr & 0xffffe00000) | 0x40000000000000 | 0x2000 | idxbits
                                                               ; 0x80bfdd72..0x80bfdd97
```

(bit 54 is the not-present marker at table level and appears again in this large-page form;
treat the per-level flag meaning as level-dependent).

and the next-level/PDE marker is `0xc8000000000486` (`0xffffffff80bfd975`). `gbase_map` ORs
`0x3000000000000` into the prot word (`0xffffffff80bf3bc0: movabs rax,0x3000000000000; or r8,rax`),
which lands in PTE bits 48-49. The base prot bits are `0x33`/`3` (bits 0,1,4,5) plus bit 6 for
writable plus bit 2 for snooped (`0x80bfd75b…0x80bfd77f`) **[C]**. This is a Sony GVM format, not
an x86 PTE: **PA is bits 12..47; bit 0 valid; the not-present value is `0x40000000000000`**
**[C]**. A hand-written leaf can therefore map any 4 KiB PA — but only if its table page can be
written, which is the whole question.

### 1.3 What vmid-0 actually maps (the answer to "is any CPU page aliased?")

Every vmid-0 mapping is created by `gbase_map_to_vmid0` (`0xffffffff80bf72f0`), which calls
`FUN_80bf39f0(edi=0, pa, gpu_va, size, prot)` (`0xffffffff80bf73b0: xor edi,edi`) — **vmid 0**
**[C]**. Its callers are the GC attach's buffer allocations and only those (§12.2 of the audit,
re-checked at `0xffffffff80682e6b` and the `gbase_initialize` call site): the pool is
`[0xf800000000, 0xfc00000000)` (`0xffffffff80bf19f9: FUN_80b7f290(0xf800000000,0x400000000)`).
The 21 boot allocations are `kmem_alloc_contig` buffers (system scratch `0xf800000000`, three
rings, three queue sub-buffers, clearstate `0xf80035c000`, writeback, eop, const backup,
four×0x42000, ddid, mqd, lod). They are **kernel heap pages**, all reachable by the proven
`WRITE_DATA dst_sel=2` / `COPY_DATA src_sel=2` **[X, probe355/356]**.

**No leaf maps a CPU page, a page table, the kernel image, or the direct map.** The PT root pages
(`0x64de0000…`) are not themselves in the pool and have no GPU VA. This is the structural fact
that closes every "write a PTE through a GPU VA" idea: there is no self-map. **[C]**

### 1.4 vmid-1

vmid1 is the WebContent GC context (`ctx->vmid`, forced into every submitted IB). Its PT base
register is `5` (PA 0) and its VA window is `[0,0)` (`0x290d/0x292d` = 0) **[X, probes 293/492]**.
Therefore any address in a vmid1 IB resolves through the default page, not the PT — which is
exactly the "no fault, executes NOPs" / async-fault split seen in probes 458/487/488/489/499/501
**[X]**. The clone values are *correct* and were tested: `0x28ed=0x64de0005`,
`0x292d=0x0fbfffff` (vmid0's measured end, probe500) **[X, probe501]**, but probe501 did **not**
issue the TLB invalidation (`0x2890`, §3.3) — the one missing step.

---

## 2. Command-surface facts that decide the candidates (instruction level)

### 2.1 `gc_insert_indirect_buffer 0x80e22dc0` — the vmid field is per-packet and reachable

`0xffffffff80e22dc0` **[C]**:

```
copyin(user_va, slot, num*0x10)                                   ; 0x80e22e51 call 80460eb0
for each 16-byte record:
  op = dw0 ; if (op != 0xc0023300 && op != 0xc0023f00) return 0x804c0010
  ad = qword@+8 ; if ((ad & 0xfffff00000000) == 0) return 0x804c0011
  bzhi  ad, 52                     ; 0x80e22efe  keep bits 0..51
  ad |= (vmid & 0xf) << 56         ; 0x80e22ed4/edb  (vmid = 4th arg = ctx->vmid)
  *(u64*)@+8 = ad
```

`(vmid&0xf)<<56` = **dw3 bits 24..27**. The driver's own builder `FUN_80e22bb0`
(`0xffffffff80e22bb0`) writes `0xc0023f00`, addr, addr>>32, and
`dw3 = (size>>2) | (vmid<<24) | 0x80000000` (`0x80e22bf5 shl r12d,0x18`, `0x80e22c1f shr eax,2`,
`0x80e22c29 or r12d,0x80000000`). The cross-process submit `0xc018810a` passes the *target
process's* `vmspace+0x1ec` vmid into this same argument. **The field selects the address space
used to fetch the IB.** **[C]**

The address and size are unvalidated, but the address is a GPU VA and is translated in that vmid;
a user VA is not a GPU VA (probe284 fault **[X]**).

### 2.2 The frame-open raw slot `0xc0488131` — 11 ring dwords, two forced type-0 writes, one free IB

`FUN_8096a540` (`0xffffffff8096a540`) / `FUN_8096ad90` (`0xffffffff8096ad90`) assemble this
11-dword block into the **vmid-0** ring (frame path runs in vmid0: probe490 **[X]**):

```
dw0..2  = data[0x30..0x3b]                       (user)          IB1 hdr/addr
dw3     = (data[0x3c] & 0xfffff) | 0x01000000    (forced)   ; 0x8096a5cc..0x8096a5d8
dw4     = data[0x04]                             (user)     <- payload of the dw3 type-0 write
dw5..6  = data[0x08], data[0x0c]                 (user)          raw3
dw7..9  = data[0x10], data[0x14], data[0x18]     (user)          IB2 hdr/addr
dw10    = (data[0x1c] & 0xfffff) | 0x01000000    (forced)   ; 0x8096a60c..0x8096a617
```

The forced value is a **type-0 packet**: `bits31:30=0`, `count = bits29:16 = 1`,
`reg = bits15:0 = data[0x3c]&0xffff`. It writes **one config register** of our choosing
(reg `< 0x10000`) with the 32-bit value in `dw4` **[C]** (with `data[0x3c]` bits 17..19 clear the
count is exactly 1; the working probe355 layout `data[0x3c]=0xc0001000` satisfies this). That is
why `dw4` is never executed as a
packet, and why registers ≥ `0x10000` (hub-1 `0x1a72b`, `0x1a6d0`) are unreachable from the frame
path: **the type-0 register field is 16 bits** **[C]**.

Crucially, `dw8` is **not** forced. A packet started at `dw5` (the proven executable slot) may be
a 4-dword `PACKET3_INDIRECT_BUFFER`:

```
dw5 = 0xc0023f00        data[0x08]
dw6 = addr_lo           data[0x0c]
dw7 = addr_hi           data[0x10]
dw8 = dw3               data[0x14]   <- vmid bits 24..27 and size are fully ours
```

So **one frame-open call can emit an INDIRECT_BUFFER tagged with an arbitrary VMID (0..15)** and
an arbitrary 40-bit GPU VA **[C]**. The prior work assumed the two forced dwords pinned the vmid
to `ctx->vmid`; they do not, for an IB started at `dw5`. (`dw4`-started packets never execute —
probe473 **[X]** — which this layout now explains.)

*Value:* an IB with `vmid=0` fetches through **vmid-0's** PT, so it can execute a *long* PM4
stream that we first placed in a vmid-0 buffer (e.g. ring slack `0xf800145000`, proven writable in
probe481 **[X]**). That bypasses the 11-dword frame budget and the frame-engine wedge. It is a
length/ordering enabler, not by itself a CPU-memory reach.

### 2.3 Config-register write aliases — the filter is per-form, not global

* `SET_CONFIG_REG` (op `0x68`) commits for the active context registers but is filtered for
  `0x2985/0x2986` and `0x2840` (probes 319/320/326/438) **[X]**.
* `WRITE_DATA dst_sel=0` (`{0xc0033700, ctrl=0x00100000, reg, 0, value}`) executes and reached
  `0x2986` (probe326) but did not change `0x2840` (probe438) **[X]**.
* **`COPY_DATA` register→register is not filtered**: `0x2985 = 0x1C00` landed and read back
  (probe447) **[X]**; `0x2985` was programmed repeatably from GPU memory via `src_sel=2 →
  reg` (probe452) **[X]**. This is the aperture's entry point.
* The frame's forced type-0 write (§2.2) is a third alias, one register per frame, no filter
  proven either way.

Filtering is therefore **register- and form-specific**. The blanket statement "GMC registers are
filtered from ring emission" is false for `COPY_DATA` and should not be cited.

### 2.4 `0xc010812c` (clearstate patch) — vmid-0 IB, context registers only

`FUN_80e23030` (`0xffffffff80e23030`) ends with
`FUN_80e22bb0(queue, cpu, gpu, size, r8d)` with `xor r8d,r8d` (`0xffffffff80e2311f`) → **vmid 0**
**[C]**. The only packets it emits are `SET_CONTEXT_REG` `0xa000..0xa3ff`
(`FUN_80cb2fb0`), which are draw-consumed state. Live, non-faulting, but no memory side effect
(probe P7/hardware **[X]**). Not a bridge.

### 2.5 `0xc0848119` LOD report — a GPU VA, not a PA

`FUN_8053d7b0` (`0xffffffff8053d7b0`) is the driver's own use of the same register quad:
`r15=[softc+0x1b8]` (CPU VA), `r14=[softc+0x1c8]` (**GPU VA**) (`0x8053d840`, `0x8053d86f`),
then `0x20ad=0x1040`, `0x20ae=gpu_va>>6`, `0x20af=gpu_va>>38`, `0x20b0=0x30080000`
(`0x8053d860…0x8053d8a2`). `0xc0848119 data[0]=0x10001` writes the same quad with our vmid in
bits 23-26 (`audit §6.1`). **The address is a GPU VA in the caller's vmid.** It cannot name a CPU
PA. PROVEN negative.

### 2.6 `d_mmap` — a PCI BAR slice, not memory

`0xffffffff8092e785…0xffffffff8092e79c`: `paddr = *(u64*)(softc+0x41148) + offset + 0x4000`,
`offset ≤ 0x3fff`, `*memattr=0`. `softc+0x41148` is the **BAR2 resource start** stored once at
attach (`0xffffffff80928aa2`), i.e. a bus/physical MMIO address, not a DRAM page. A CPU
read/write is a PCIe MMIO transaction; the observed `0xff` fill (probe283/284 **[X]**) is an
unimplemented decode, not RAM. Only page 0 maps (`0xffffffff` for offsets 0x1000/0x2000/0x3000
**[X]**). PROVEN negative.

---

## 3. The three CPU-PA mechanisms in the GMC

### 3.1 System aperture (global) — **the bridge**

Registers (BAR5 dword indices = byte/4):

| index | AMD name | driver action |
|---:|---|---|
| `0x2985` | `GCMC_VM_SYSTEM_APERTURE_LOW_ADDR`  | `0` then `1` |
| `0x2986` | `GCMC_VM_SYSTEM_APERTURE_HIGH_ADDR` | `0x22000` then `0` |
| `0x2987` | `GCMC_VM_MX_L1_TLB_CNTL`            | `(old & 0xffffc786) \| 0x1859` → `0x1d59` |
| `0x296b` | `GCMC_VM_FB_OFFSET`                 | read only |
| `0x2980` | `GCMC_VM_FB_LOCATION_BASE`          | read only |

Instruction evidence **[C]**: `0xffffffff80bf7e60 mov [rax+0xa614],0` /
`0xffffffff80bf7eba mov [rax+0xa618],0x22000` / `0xffffffff80bf7f14 … ,1` /
`0xffffffff80bf7f41 … ,0`; MX_L1_TLB at `0xffffffff80bf8189…0xffffffff80bf821c`. The identical
sequence exists in 14.22 (`0xffffffff80bf9580/95da/9634/9661`) **[C]**.

Semantics: `LOW/HIGH` are 30-bit page numbers in 256 KiB units (`addr>>18`), and inside the window
the GPU translates **VA = PA** (this is the linear VRAM/system aperture; `SYSTEM_ACCESS_MODE`
bits 4:3 = 3 in `0x1d59`). At init the driver briefly opens `[0, 34 GiB)` — the whole address
space — then closes it to `[256 KiB, 0)`. **[C]** for the registers/units; **[X]** for the values;
**[I]** for the identity semantics (the only reading consistent with a 34 GiB init window and
with AMD's `init_system_aperture_regs`).

Reachability: `COPY_DATA reg→reg` from the frame-open raw slot, live from WebContent
(gen∈{2,3}) **[X]**. `0x2985` and `0x2986` are both `< 0x10000`, so they are also reachable through
the forced type-0 write.

Why it is not already in hand: every activation crashed (probe453 at `[0x70000000,0x70080000)` +
invalidate; probe455 at `[0x80000000,0x80080000)` without invalidate; probe456 the compressed
chain) **[X]** — while programming the same window and *not* touching it survived (probe454
**[X]**). That pattern says the aperture is globally visible: while it is on, any GPU client whose
VA falls in the window is redirected, and the GPU sees a fault/reset. It is not a kernel-code
gate.

### 3.2 Context-1 identity aperture (per-vmid) — unverified, and probably misaddressed

`GCVM_L2_CNTL` is `0x2840` (driver writes `0x80701` = mode 1/PT at
`0xffffffff80bf8270`; invalidate `0x2841=3` at `0xffffffff80bf82ca`) **[C]**.

The prior work assumed the identity window is `0x2852..0x2857` and wrote `0x2854`/`0x2856`
(probes 457/458/490). **The kernel never writes `0x2852..0x2857` as MMIO.** The only code that
touches those dword offsets is `sceAcvHwStartWave`'s per-wave descriptor store
(`0xffffffff805b6baf/0x805b6bce/0x805b6bd5` write `[r13+0xa148/0xa150/0xa158]` where `r13` is a
`0xa160`-stride wave array — `0xffffffff805b69ee imul rax,rax,0xa160`), and the getter
`0xffffffff805b3390` reads the same struct. It is a coincidence of offsets, not MMIO. **[C]**

The canonical AMD offsets put the identity aperture at `GCVM_L2_CONTEXT1_IDENTITY_APERTURE_LOW/HIGH_ADDR`
(`0x15d7/0x15d8`), which with this image's GC block base is **`0x2857/0x2858`** (base `0x1280`,
the value consistent with `GCVM_L2_CNTL=0x15c0`) or **`0x285b/0x285c`** (base `0x1284`, the value
the audit's FB-elision pinned). Either way it is **not** `0x2854/0x2856`. So probes 457/458 never
programmed the identity aperture at all, and "context-1 identity is not bootstrappable" is not
established. **[I]** — the exact base (0x1280 vs 0x1284) is the one open reference question.

This matters because the identity aperture is *per vmid1*, so it does not disturb the vmid-0 frame
ring or other clients — the safe analogue of §3.1.

### 3.3 PT-base clone + TLB (the IB bootstrap)

`0x28ed = 0x64de0005` and `0x292d = 0x0fbfffff` are correct, programmable, and were tested
(probe501 **[X]**). The missing step is `_gbase_set_context_va_space`'s companion
`gbase_tlb_flush` (`0xffffffff80bffe80`):

```
reg = 0x2890 (hub0) / 0x1a6d0 (hub1)             ; 0x80bffe8d / 0x80bffe9c
v = RREG(reg); btr v, vmid; WREG(reg, v)         ; 0x80bffecb/0x80bffed7/0x80bffef6
```

`0x2890` is `< 0x10000` and reachable; `0x1a6d0` is not. If the CP's vmid1 TLB cached the
empty-window/default translation, probe501 would fetch the default page (zeros/NOPs) — the
observed "no effect, delayed crash" **[I]**. Whether the CP's user-IB fetch uses hub0 (`0x28eb`)
or hub1 (`0x1a72b`) is unresolved; if hub1, the clone is **structurally impossible from PM4**
because hub1 indices exceed the 16-bit register field of every ring write form **[C/H]**.

### 3.4 Default/fault page

`0x296c/0x296d` = default page = `0x64ddc000` (immediately below the PT roots). Prior probe:
writing it stalls the queue, and a faulting TC read still faults instead of redirecting
(probe ~327-331 **[X]**). It covers only the fault path, not normal accesses; not usable.

---

## 4. Ranked candidates

| # | packet / register | translation | CPU target | effect | reachable from WebContent | conf |
|---|---|---|---|---|---|---|
| **C1** | `COPY_DATA` reg→reg: `0x2985:=LOW`, `0x2986:=HIGH` (frame raw slot, or forced type-0), then `WRITE_DATA {0xc0033700, ctrl=0x200, addr, value}` | GPU VA in `[LOW<<18,HIGH<<18)` → PA = VA | any host PA; concretely the vmid-0 PT root at `0x64de0000` | arbitrary physical R/W; write a PTE or overwrite a kernel page | **yes** (`0xc0488131`, gen∈{2,3}; reg < 0x10000) | PROVEN reg+semantics [C/X/I]; stability HYPOTHESIS |
| **C2** | frame raw slot, IB at `dw5` with `dw8 = (size>>2)\|(vmid<<24)\|0x80000000` | CP fetches through vmid `k`'s PT | vmid0 only (kernel GPU buffers) | arbitrary-length PM4 in vmid0, bypassing the 11-dword frame budget | **yes** | layout PROVEN [C]; CP-honours-vmid INFERRED [I] (cross-process submit needs it) |
| **C3** | `0x2840 := 0x00180701` (mode 3) + identity window at `0x2857/58` or `0x285b/c`, then `WRITE_DATA dst_sel=2` | vmid1 VA = PA inside window | any PA < window top | per-vmid physical R/W without touching vmid0/other clients | yes (regs < 0x10000) once a vmid1 IB runs | window addr INFERRED [I]; mode bits [I]; needs C4 |
| **C4** | `0x28ed:=0x64de0005`, `0x292d:=0x0fbfffff`, `0x2890: btr(vmid1)`, then `0xc0108102` IB | vmid1 PT = vmid0 root | vmid0 GPU buffers only | user IB executes in vmid0's space → long PM4; prerequisite for C3 | **yes** | writes PROVEN [C/X]; fetch HYPOTHESIS (probe501 negative; TLB untested) |
| **C5** | `0x28eb/0x28ec := PA_of_fake_PT`, PTEs in that page | vmid0 PT → fake PT | arbitrary PA if fake PT PA known | full VA map control | yes | blocked: no known-PA writable page [C-negative] |
| **C6** | `0x296c/0x296d := PA` | fault redirect | that PA | fault-path only | yes | HYPOTHESIS; prior negative [X] |
| **C7** | GPU-buffer UAF / stale PTE (spoof fence, free while PT-mapped) | stale PTE → reallocated page | reallocated kernel object | write-after-free | — | **closed**: GC buffers are global, never freed while PT-mapped; resource slots come from a pre-mapped pool [C] |
| **C8** | `d_mmap` `BAR2+0x4000` | PCI BAR bus addr | none | MMIO read/write of an unimplemented BAR slice | yes | PROVEN negative [C/X] |
| **C9** | `0xc0848119` LOD report | GPU VA ([softc+0x1c8]) | none | GPU DMA into our vmid | yes | PROVEN negative [C] |
| **C10** | `dbggc` / `uvd_dec/enc` / `a53mm` / `ajm*` | — | — | — | **no** (open EPERM/ENOENT/authid/cap62) | PROVEN negative [X] |

---

## 5. Best safe oracle (the one boot worth spending)

**Goal:** prove `VA = PA` through the system aperture *without* covering any live GPU VA.

The only known-safe region is the kernel's own GMC/PT arena at `0x64d?????`: no vmid-0 VA lives
there (the pool starts at `0xf800000000`), and the driver itself used a 34 GiB identity window at
init, so the mechanism is supported. A 256 KiB window on the PT root:

```
LOW  (0x2985) = 0x64dc0000 >> 18 = 0x1937
HIGH (0x2986) = 0x64e00000 >> 18 = 0x1938      -> window [0x64dc0000, 0x64e00000)
```

Sequence (one cold boot, one ROP chain, no invalidate, no close between the write and the read):

1. zero-risk baseline: read back `0x28eb/0x28ec` (`0x64de0000/0`), `0x292b` (`0x0fbfffff`),
   `0x2987` (`0x1d59`), `0x2890` — confirms the model and the vmid1 register state;
2. `COPY_DATA reg→reg`: `0x2985 := 0x1937`, `0x2986 := 0x1938` (memory→reg form from probe452
   is the reliable one);
3. `COPY_DATA src_sel=2` read of **GPU VA `0x64de0000`** into `0x226e`, then `0x40108129`.
   Expected: `0x00400000` (low dword of the not-present fill `0x40000000000000` at entry 0).
   A `0x0ff00000` means the copy did not execute; a crash means the window collided.

If it returns `0x00400000`: the bridge is **proven**, and the immediately following step is
`WRITE_DATA dst_sel=2` of a crafted 4 KiB leaf into VA `0x64de0000 + 8*idx` (idx of a chosen GPU
VA), which maps an arbitrary PA — i.e. full physical R/W with the PT as the weapon, no further
aperture exposure needed.

If the narrow window also crashes, the system aperture is operationally closed on 14.00 and the
only path left is C3/C4 (per-vmid context-1 identity), which needs the correct window register
(§3.2) and the TLB flush.

**Do not** use the forced type-0 write for the aperture: the type-0 form is a `SET`-class write
and may be filtered like `SET_CONFIG_REG`; `COPY_DATA` is the proven bypass.

---

## 6. Ruled out (with the exact reason)

1. **"vmid-0 maps a CPU page / the kernel image / a page table."** No. Every vmid-0 leaf comes
   from `gbase_map_to_vmid0` (`0xffffffff80bf73b0 xor edi,edi`) over `kmem_alloc_contig` buffers;
   the PT root and sub-tables are never mapped into the GPU VA space. **[C]**
2. **"A user IB can write a GPU VA that maps a CPU page."** Only if the aperture is on. vmid1's PT
   is empty (base 5, window `[0,0)`); cloned vmid0's PT maps only GC buffers. **[C/X]**
3. **"A user IB can program GMC/PTE registers."** GMC *config* registers yes (`COPY_DATA`
   reg→reg, `WRITE_DATA dst_sel=0`; probe447/452/probe326), *PTEs* no — a PTE is table memory,
   and no PM4 selector addresses host memory. **[C]**
4. **"A user IB can make the CP fetch a second-level IB from a CPU page."** Only through the
   aperture. The IB's vmid field selects a PT, and no PT maps host memory. **[C]**
5. **"`gc_insert_indirect_buffer` is an arbitrary-PA primitive."** No: the address is a GPU VA
   translated in the forced vmid; probe284's user-VA IB faulted. **[C/X]**
6. **"`d_mmap` maps BAR2 memory."** No: `softc+0x41148` is the BAR bus address; it is an MMIO
   decode, reads `0xff`, and pages 1-3 reject. **[C/X]**
7. **"`0xc0848119` gives a physical DMA target."** No: it programs the LOD report address from
   `softc+0x1c8`, a GPU VA, plus our vmid. **[C]**
8. **"`0xc010812c` writes memory."** No: vmid-0 IB (`xor r8d,r8d` at `0xffffffff80e2311f`) of
   `SET_CONTEXT_REG` only. **[C]**
9. **"GMC registers are filtered from the ring."** False as stated: `SET_CONFIG_REG` and
   `WRITE_DATA dst_sel=0` are filtered for some registers, `COPY_DATA reg→reg` is not
   (probe447/452). **[X]**
10. **"The system aperture is not identity."** Superseded: the driver opens `[0,34 GiB)` identity
    at init; `LOW/HIGH` are 256 KiB page numbers. What failed is runtime *activation*, not
    identity. **[C/X/I]**
11. **"dbggc / uvd / a53mm / ajm reach the GPU or a PA."** All gated (`dbggc` needs authid
    `0x…0006`/`80811820`; `uvd_*` needs cap62/authid; `a53mm` needs an A53MM context;
    `ajm/ajmi` are ENOENT). **[X]**
12. **"A GPU-buffer UAF gives a stale PTE into a reallocated CPU object."** No reachable free of a
    PT-mapped GC buffer; the resource objects use a pre-mapped pool (`FUN_8092c870`), so the PTE
    outlives nothing. **[C]**

---

## 7. Single next step and boot worthiness

**One boot:** the §5 oracle only — a 256 KiB identity window at `0x1937/0x1938`, programmed with
`COPY_DATA`, followed immediately by a `src_sel=2` read of GPU VA `0x64de0000` and the
`0x40108129` readback, in the same ROP chain, no invalidate, no frame close. Include the
zero-risk register read-back as round 0 so the run is informative even if the aperture kills the
console.

**Worth a boot: yes.** It is the only remaining direct CPU bridge, it is cheap (two register
writes + one read), it confirms or kills the last architectural question (does the identity
aperture apply to CP/TC data accesses at runtime), and success immediately yields full physical
R/W by writing the PT root. Expected cost on failure is one console power-cycle, which is inside
the campaign's accepted risk. If it fails, the follow-up is static-only: settle the GC block base
(0x1280 vs 0x1284) to identify the real context-1 identity window, then retry C3/C4 with a TLB
flush — no boot until that register is pinned.

---

## 8. 14.22 cross-check

The mechanism is shared, not 14.00-specific **[C]**:

* aperture init `0`, `0x22000`, `1`, `0` at `0xffffffff80bf9580/95da/9634/9661` (14.00:
  `0x80bf7e60/7eba/7f14/7f41`), same `0xa614/0xa618` displacements;
* PT-base register immediates `0x28eb/0x28ec` at `0xffffffff80bffab8`/`0xffffffff80c0125a`
  and VA-window `0x290b/0x292b` at `0xffffffff80c013b3`.

Nothing in the bridge depends on a 14.00-only constant. The `0x64de…` PA and the `0xf800…` pool
are runtime values and will differ per boot; the *relationships* (PT root in the `0x64d?????`
arena, pool at `0xf800000000`) are what the oracle relies on.
