# Guest → hypervisor call surface (PS5 14.00): every VMMCALL, its callers, and userland reachability

**Date:** 2026-12-01
**Target:** retail PS5 14.00 (`26.06-14.00.00`), sandboxed WebContent (uid 1, `is_in_sandbox=1`)
**Kernel images:**
- `dump/kernel_1400/kernel_1400.elf` — 14.00, build root `J03984597`, sha256 `4286950…2b2d6`
- `dump/kernel.elf` — **byte-identical to `dump/kernel_1422.elf`**, sha256 `c2ee779…b17d`; this is the 14.22-era image the Telegram PDF analysed (same 47,651,880 bytes, same `0x4581c2` false positive). It is the "Oct 27 / later kernel" in the task.
**Scope:** static only. No hardware touched, no commits, nothing uploaded. One new file written (`research/subagent_hypervisor_vmcall.md`).

Layout used: text base `0xffffffff80210000`, `VA→file = VA − 0xffffffff80210000 + 0x10000`; rodata `0xffffffff80ef0000` @ file `0xcf0000`; RW `0xffffffff81c95000` @ file `0x1a95000`. Disassembly: capstone; decompilation: Ghidra project copy in `/tmp/opencode/ghproj_c`.

Confidence tags: **[C]** confirmed at instruction level in this image; **[I]** inferred (call-graph / subsystem naming); **[U]** unverified.

---

## 0. Verdict in one paragraph

The 42 `0f 01 d9` bytes in the 14.00 text resolve to **41 real VMMCALL sites using 29 distinct hypercall IDs across 30 wrapper functions, plus one false positive** (the `0xa` and `0xd` wrappers contain several sites each). Every real site lives in a single ~0x1D00-byte block at `0xffffffff80e3f320..0xffffffff80e40620`, which is Sony's `sys/kern/kern_hv.c` HVC layer (the file string `W:/Build/J03984597/sys/freebsd/sys/kern/kern_hv.c` is referenced from inside it). **No hypercall takes a raw userland pointer or a userland-supplied length.** The three families that ordinary WebContent activity can drive are: (a) thread execution-mode hooks, IDs `4/0x1f/5`, **no arguments**, fired on every context switch/exec; (b) `hv_managed_tlb_flush`, IDs `0x2b/0x2d`, **no arguments**, driven by the pmap/NPT-XO text-page path on exec, app-swap and exit; and (c) `hv_iommu_unmap_pt_tmr` / `hv_iommu_restore_pt_tmr`, IDs `0x14/0x15`, which take **(segment id, kernel VA, size)** and are driven from `/dev/dmem` `ioctl(0xc0308020)` — here the *flag word is fully user-controlled* and the *size is user-chosen* (64 KiB-aligned), gated only by `proc+0x588 & 4`. That dmem/`0x14` path is the only userland-reachable hypercall with a user-influenced length, and it is therefore the ranked #1 lead. The remaining 20-odd IDs are boot, PCI/IOMMU attach, AP startup/resume, TMR-violation dump, hvperf, or **entirely unreferenced (dead) in this image**.

---

## 1. The 42 scan hits

`0f 01 d9` occurrences in `[0xffffffff80210000, 0xffffffff80ef0000)`:

- **41** are inside `0xffffffff80e3f329..0xffffffff80e405a9` — the `kern_hv.c` HVC block.
- **1** at `0xffffffff80657d52` is a **false positive** (`0f 01` are the last two bytes of a `lea rcx,[rip+…]` displacement and `d9` is the first byte of `d9 ee` = `fldz`). This matches the 14.22 note's `0x4581c2` x87-overlap false positive (14.22 equivalent `0xffffffff806581c2`). **[C]**

Linear disassembly from `0xffffffff80e3f320` stays in sync through the whole block, so all IDs below are read from the instruction stream, not from byte guesses.

---

## 2. Master table: stub → ID → callers → reachable from WebContent → argument control

`reach` is what a *WebContent* process (uid 1, jailed, with a native syscall/ROP primitive but no kernel R/W) can cause. "args" describes what reaches `vmmcall`; "guest ctrl" says whether userland influences those values.

| # | VMMCALL VA | HC ID | wrapper fn | purpose (evidence) | direct callers (fn) | reach from WebContent | args to HV | guest ctrl |
|---:|---|---|---|---|---|---|---|---|
| 1 | `80e3f329` | **4** | `80e3f320` | exec-mode hook, mode 1 | `808c069e` (`808c0650`), `808eff75` (`sys_execve` 59) | **yes** — execve, task switch | none | none |
| 2 | `80e3f339` | **0x1f** | `80e3f330` | exec-mode hook, mode 0 | `808c0671` (`808c0650`), `80a2c71b` (`init_secondary_tail`), `80c1a804` (physmem probe) | **yes** — task switch | none | none |
| 3 | `80e3f349` | **5** | `80e3f340` | exec-mode hook, mode 2 | `808c06cd` (`808c0650`) | **yes** — task switch | none | none |
| 4 | `80e3f3e5` | **0xa** | `80e3f3d0` | poll/wait, −100000 retries, `boot`-time | 7 sites in `8070xxxx` (iommu attach/resume/table) | no (boot/attach) | none | none |
| 5 | `80e3f473` | **0xb** | `80e3f410` | in/out pointer exchange (`[rdi]`,`[rsi]`,`[rdx]` read, written back) | `80701b43`, `80704744`, `8070484e`, `80704b68` (iommu) | no | 3 × qword in/out | none (kernel structs) |
| 6 | `80e3f4a3` | **6** | `80e3f490` | map/lookup with 2 out-words | `80703a22`, `80703ce2` (`iommu_pci_attach`/`resume`) | no | rdi, rsi, rcx, +2 out | none |
| 7 | `80e3f4bc` | **7** | `80e3f4b0` | table op, 1 arg | `80703d9b`, `80705235` (`iommu_allocate_table_memory`) | no | rdi | none |
| 8 | `80e3f4de` | **8** | `80e3f4d0` | table op, 2 args | `80701507`, `80703df8` (iommu) | no | rdi, rsi | none |
| 9 | `80e3f4fe` | **9** | `80e3f4f0` | table op, 2 args | `8070167e` (iommu) | no | rdi, rsi | none |
| 10 | `80e3f521` | **0xc** | `80e3f510` | 3-arg + 2 out | **none** | **dead** | — | — |
| 11 | `80e3f59a` | **0xd** | `80e3f530` | 16 iterations, subop index 0..15, 4 qwords each (register/state snapshot) | `80ec1523` (`tmr_violation_worker`) | no (TMR violation only) | subop, 4 out | none |
| 12-19 | `80e3f6c7`…`80e3f81b` | **0xd** | `80e3f600` | 8 sites, subop 0..7 taken from a caller array, 4 qwords each | `80ec1519` (`tmr_violation_worker`), `80ec171c` (`tmr_check_on_boot`) | no | subop | none |
| 20 | `80e3f882` | **0xf** | `80e3f870` | AP resume, 3 args | `80599f79`, `80a95b8d` (acpi AP resume) | no | rdi→edx, rsi→rcx, rdx→rbx | none |
| 21 | `80e3f899` | **0x10** | `80e3f890` | AP startup, no args | `80599bbf`, `80a95aad` (AP boot) | no | none | none |
| 22 | `80e3f969` | **0x14** | `80e3f8a0` | **`hv_iommu_unmap_pt_tmr(id, addr, size)`** | `804c2ffc` (`psp_mbox_map_tmr`), `8063fc81`/`8063fcc3` (`hv_iommu_restore_pt_tmr` wrapper), `80edfaca` (`tmrMap`), `80ee0131` (`sceSblSvpMapPrdyTeeArea`) | **YES** — `/dev/dmem` `0xc0308020` | id, kva, size | **size user-chosen; kva from user-chosen DMEM offset** |
| 23 | `80e3fb93` | **0x15** | `80e3fad0` | **`hv_iommu_restore_pt_tmr(id)`** | `804c30b5`, `80640151`, `80edfb56`, `80edfcee`, `80ee01ed`, `80ee02b7` (same TMR/SVP set) | **YES** — same dmem path, plus process exit | id | id fixed (0x12 for SVP) |
| 24 | `80e3fc99` | **0x20** | `80e3fc90` | no args, `ret` | **none** (CFI thunk `8046d720` unreferenced) | **dead** | — | — |
| 25 | `80e3fcb9` | **0x2e** | `80e3fca0` | last-ref release: `lock xadd [rdi]`, then VMMCALL | **none** (thunk `8046d728` unreferenced) | **dead** | rdi | — |
| 26 | `80e3fd0c` | **0x13** | `80e3fd00` | **IPI send** (caller programs MSR 0x830 = x2APIC ICR) | `807817ef` (`80781740`, lapic IPI raw) | indirect (any IPI) | rdi = APIC command | none (kernel-built) |
| 27 | `80e3fd7f` | **0x1b** | `80e3fd20` | 6-arg op with global lock | **none** | **dead** | rdi, rsi, rdx, rcx, r8, r9 | — |
| 28 | `80e3fe43` | **0x1c** | `80e3fe00` | no args, retries | **none** | **dead** | none | — |
| 29 | `80e3fed0` | **0x1d** | `80e3fec0` | 2 args | **none** | **dead** | rdi, rsi | — |
| 30 | `80e3fee9` | **0x1e** | `80e3fee0` | no args | **none** | **dead** | none | — |
| 31 | `80e3ff2b` | **0x26** | `80e3fef0` | packs `(arg<<16)|(arg<<8)|byte` into rdx | **none** | **dead** | rdi, rsi, rdx, rcx, r8 | — |
| 32 | `80e3ff52` | **0x27** | `80e3ff40` | 1 derived arg | **none** | **dead** | derived | — |
| 33 | `80e3ff7e` | **0x28** | `80e3ff60` | 3 args, 2 outs | **none** | **dead** | rdi, rsi, rdx | — |
| 34 | `80e40013` | **0x2b** | `80e3ffa0` | **`hv_managed_tlb_flush()`** (error string), 200 retries | `80db56a3` (`80db5640`, NPT-XO per-page map) | **yes [I]** — pmap_enter on XO text | none | none |
| 35 | `80e40183` | **0x2d** | `80e40110` | `hv_managed_tlb_flush` variant (same error string) | `80db57d0`, `80db5859`, `80db58e7`, `80db61a7` (NPT-XO/vmerr) | **yes [I]** — same | none | none |
| 36 | `80e403dd` | **0x12** | `80e40280` | hvperf counter flush/poll; kobj method `SceHvPerfFlush` | CFI thunk `80469348`, rodata method table `81021590` | no (perf worker only) | thread, 0, buf, 0xc2 | none |
| 37 | `80e405a9` | **0x2c** | `80e405a0` | VMMCALL then `lock cmpxchg [rdi+4]` | **none** (thunk `8046d730` unreferenced) | **dead** | rdi | — |

(9 `0xd` sites are collapsed into rows 11–19 — one site in `0x80e3f530` plus eight in `0x80e3f600`; 5 `0xa` sites into row 4. Total real sites = 41.)

Note on ID `0xa`: it is a **wait/poll helper inlined into five functions** — `0x80e3f3d0` (standalone), and inside the `0x14` (`0x80e3f8a0`), `0x15` (`0x80e3fad0`), `0x1b` (`0x80e3fd20`) and `0x1c` (`0x80e3fe00`) wrappers, where it spins up to 100000 times after an `rdtsc`-based timeout. It takes no arguments.

**Dead means dead in this image.** I verified by three independent searches over the whole file: (1) every `e8/e9/eb rel` that lands on the wrapper, (2) every `R_X86_64_RELATIVE` addend in `[0x80e3f000,0x80e40700)` — **zero**, (3) every RIP-relative `lea/mov` in text targeting that range — **zero**. Wrappers `0xc,0x20,0x2c,0x2e,0x1b..0x1e,0x26..0x28` have no caller and no function-pointer reference, so they cannot be entered at all. This is a real negative result, not a scanning artefact.

---

## 3. The three userland-touchable families in detail

### 3.A IDs `4` / `0x1f` / `5` — thread execution-mode hook, no arguments

`0xffffffff808c0650` is a small dispatcher on `*(u8*)(*(u64*)(td+8) + 0x590)`:

```c
mode = *(u8*)(*(u64*)(param_1+8) + 0x590);
if (mode == 2) { hc5();  *(u8*)(gs:0x878) = 2; wrmsr(0xc0000103, ...); }
if (mode == 1) { hc4();  *(u8*)(gs:0x878) = 1; wrmsr(0xc0000103, ...); }
if (mode == 0) { hc0x1f(); *(u8*)(gs:0x878) = 0; wrmsr(0xc0000103, ...); }
```

`0xc0000103` is `MSR_TSC_AUX`; the code writes a per-CPU/thread id derived from `gs:0x34`. This is a "which world is this thread in" notification to the hypervisor (the natural reading is: user/XO world vs kernel world), and it fires on the exec-mode transition. The execve evidence is explicit:

```
808eff6d: mov byte ptr [r14 + 0x590], 1     ; set mode = 1
808eff75: call 0xffffffff80e3f320           ; hc 4, no registers set up
```

**No argument registers are touched before any of the three VMMCALLs**, so even though these are reachable from essentially every syscall (they are on the context-switch path), there is nothing to control. Worth knowing only because it proves WebContent can *execute* VMMCALLs at will — the HV therefore sees a steady stream of legitimate hypercalls from a jailed process, which makes a fault-injection probe unobservable.

### 3.B IDs `0x2b` / `0x2d` — `hv_managed_tlb_flush`, no arguments

`0xffffffff80e3ffa0` and `0xffffffff80e40110` both reference the format string `[KERNEL] hv_managed_tlb_flush()=%d`, both VMMCALL first and then do `rdtsc` instrumentation + up to 200 retries. They are called from the **NPT-XO / pin-executable** stack:

```
pmap_enter (0x80839480) ─┐
pmap_enter_object (0x8083ae90) ─┼→ 0x80db5640 (per-page NPT-XO map)
                                │      ├ sceSblAuthMgrReserveMemory / PinExecutableMemory
                                │      ├ vm_page_pinexec_with_retry
                                │      └ hc 0x2b  (hv_managed_tlb_flush)
                                └→ 0x80db5f40 (batch builder, 0x80 records max)
                                       └ hc 0x2b + hc 0x2d per record
```

Callers of the batch builder (`0x80db5f40`) name the subsystem: `application_nptprot_handle_ownerchange_blk` (`0x80c117a5`), `app-sysbudget-invalidate` (`0x80c058b0`), `before-suspend-complete` (`0x80cba760`). String evidence in that code: *“failed to invalidate held NPT text page before appswap appid=%#x m=%p pa=%#lx flags=%#”*.

So IDs `0x2b/0x2d` are the point where the guest kernel tells the hypervisor *"these physical pages are user-executable text, flush the translation"*. The arguments are derived from `struct vm_page *` at `+0x30` (PA) and `+0x62` (PG_XO/PG_EXEC bits), never from user registers.

**Why this still matters:** this is the NPT programming interface, and the known 14.00-only hypervisor bug lives exactly here — *“Hypervisor NPT mapping bug, 14.00, fixed 14.10; root-0 NPT no longer maps hypervisor memory from 14.10”* (`research/kernel_landscape_1400.md` §1). If the 14.00 HV NPT root can be induced to map hypervisor memory, this is the family that touches NPT from an unprivileged process. It is reachable from ordinary `mmap(PROT_EXEC)`+fault, `jitshm_create` (533) and app-swap syscalls (`suspend_process` 561, `resume_process` 562, `prepare_to_*` 614/651, `app_save` 710, `end_app_mount` 707). Argument control: **none**, so it cannot be steered directly — only triggered.

### 3.C IDs `0x14` / `0x15` — TMR/SVP page-table map, **user-influenced length**

This is the only userland path that reaches a VMMCALL with values derived from a user buffer.

Chain, all verified at instruction level:

```
/dev/dmem%d (mode 0777, cdevsw 0x81cf7850, d_ioctl 0x805da790)
  ioctl 0xc0308020 (RW 0x30)          ; "allocate with extra flag word q5"
    q5 (user u64) → param_10 (u32)    ; mov ... ; uVar13 = (u32)param_3[5]
    FUN_805cc260(container, subtype, prot, curproc,
                 q0 hint, q1 limit, q2 size, q3 align, q4.lo type,
                 param_10 = (u32)q5, out)
      if ((int)param_10 <= -0x10000000)      ; bit31 set, unsigned ∈ [0x80000000,0xF0000000]
      if (param_4 != 0 && (param_10 & 0x40000000))  return EINVAL   ; bit30 forbidden
      if (param_7 & 0xc000)                  return EINVAL          ; size must be 64K-aligned
      if ((*(u8*)(proc+0x588) & 4) == 0)     return EINVAL          ; <-- capability gate
      ... find free DMEM extent ...
      if ((int)param_10 <= -0x10000000) {
          kva = FUN_805cbfc0(container, start);      ; DMEM addr -> kernel VA
          r = FUN_80ee00f0(kva, size);               ; sceSblSvpMapPrdyTeeArea
          if (r != 0) return EBUSY(0x10);
      }
```

and

```c
int sceSblSvpMapPrdyTeeArea(u64 kva, u64 size) {         // 0xffffffff80ee00f0
    if (size == 0 || ((size | kva) & 0xffff)) return EINVAL;   // only 64K alignment is checked
    r = hc_0x14(0x12, kva, size);                             // VMMCALL, id=0x12, addr, len
    if (r) { ... "hv_iommu_unmap_pt_tmr failed" ... }
    SecReg(3, {kva, size});                                   // secure-register the region
    if (SecReg fails) { hc_0x15(0x12); return ...; }           // undo
    return 0;
}
```

The stub itself (`0x80e3f8a0`) is `hv_iommu_unmap_pt_tmr(id, addr, size)` (its failure string is `ERROR: %s(%d) hv_iommu_unmap_pt_tmr(%d) failed`). Its wrapper performs **no range or length validation whatsoever** — the only check in the whole path is `(size|kva) & 0xffff == 0` in the caller.

**What the guest controls here:**
- `q5` → the 32-bit flag word seen by the hypercall-adjacent code (must be exactly `0x80000000` to take the branch; `0x90000000` is rejected earlier by the `q5 & 0x30000000` test; any bit30 setting is rejected when `proc != 0`).
- `q2` (size) → the `size` passed to the VMMCALL. Only constraints: `size & 0xc000 == 0` (14.00/14.22 allocator) plus the 64K alignment check in the SVP wrapper. There is **no upper bound in the wrapper**; the DMEM allocator's own `limit` (≤ `0x5000000000`) is the only cap.
- `q0` (hint within the container aperture) → shifts `kva` inside the DMEM window via `FUN_805cbfc0`.

**What is not controlled:** `id` is the constant `0x12` on the SVP path (0..N TMR segment ids on the other paths), and `kva` is a kernel DMEM address, not an arbitrary kernel VA.

---

## 4. Ranked list of userland-reachable hypercalls with input worth probing

| rank | ID | entry point | why it is interesting | input quality |
|---:|---|---|---|---|
| **1** | **0x14** (`hv_iommu_unmap_pt_tmr`) | `/dev/dmem` `ioctl 0xc0308020`, `q5=0x80000000` | user-chosen **size** (64K-aligned, unbounded in the wrapper) and user-chosen **DMEM offset → kva** reach a VMMCALL; only gate is `proc+0x588 & 4`; the wrapper validates nothing but alignment; this is the canonical "unchecked length into the hypervisor" shape | **strongest** — flag word fully user-controlled, size user-chosen, id fixed |
| 2 | **0x2b / 0x2d** (`hv_managed_tlb_flush`) | pmap_enter on XO text / app swap | no arguments, but this *is* the NPT programming family in which the known 14.00 HV NPT bug lives (fixed 14.10). Reachable from ordinary exec-mapping faults and the app-swap syscalls | none directly — trigger-only |
| 3 | 0x15 (`hv_iommu_restore_pt_tmr`) | dmem release / process exit | id-only; useful as the "undo" oracle for rank 1 | none |
| 4 | 0x13 (IPI) | any IPI source | one argument (APIC command word); could be interesting only if a kernel path ever derives it from user data | weak |
| 5 | 4 / 0x1f / 5 | context switch / execve | **no arguments**; only proves VMMCALL execution from the jail | none |
| — | 6–0xb, 0xd, 0xf, 0x10, 0x12, 0x1b–0x1e, 0x20, 0x26–0x28, 0x2c, 0x2e | boot / IOMMU attach / TMR dump / hvperf / dead | not reachable from WebContent | — |

**Honest caveat:** rank 1 is not a vulnerability by itself. Even if `proc+0x588 & 4` is set, the hypervisor receives a real DMEM kernel VA and a size inside the DMEM aperture; a compromise requires the HV's TMR/NPT handler to mishandle a large `size` or an offset that crosses a region boundary. That is exactly the kind of thing the 14.00 NPT bug suggests, but it is unproven. What *is* now proven is that the guest-side validation is only an alignment check, so the HV is the only thing standing between a user process and a large `(addr,len)` hypercall.

---

## 5. What the hypervisor side appears to do (from the 14.22 HV note)

The Telegram PDF's `hypervisor_14.22.elf` analysis (`research/ Telegram Dump/PS5_FW_14.22___*`) shows the HV is **not** a blind dispatcher:

- an argument validation path does a bounded byte scan (`cmpb $0x0,(%rbx,%rax,1)` loop over `%rcx`, `0x3d610..`),
- it tests `0x24(%rsi)` against `4`,
- it loads a diagnostic canary `0xdecafe1cedc0ffee` into `%r11`,
- it has RO-segment permission enforcement (`[WARN] RO segment permission change failed with %d, %p+0x%lx`), shadow-stack and `MAP_FLAG_RESERVED_FOR_XO` strings.

So the HV validates and has its own bookkeeping. A guest-side over-long `size` in `0x14` would meet that validator — which is precisely what a probe should measure (does a 64 KiB-aligned but oversized/extending request get rejected cleanly, or does it get truncated/rounded?).

---

## 6. 14.00 vs the later image (`dump/kernel.elf` = 14.22)

1. **Same VMMCALL sites, same 29 IDs, same counts.** 41 real sites + 1 false positive in each image; extracted ID multisets are identical (`4,5,6,7,8,9,0xa×5,0xb,0xc,0xd×9,0xf,0x10,0x12,0x13,0x14,0x15,0x1b,0x1c,0x1d,0x1e,0x1f,0x20,0x26,0x27,0x28,0x2b,0x2c,0x2d,0x2e`). No ID added or removed. **[C]**
2. **The whole HVC block is instruction-identical modulo relocation.** A `difflib` comparison of `0x1ce0` bytes of disassembly from each `mov eax,4; vmmcall` anchor produces only address/`call`-target differences (different call targets because of layout), no added instructions, no added checks.
3. **`sceSblSvpMapPrdyTeeArea` is unchanged.** The 14.22 copy (string at `0x8155b941`, function `≈0x80ee3840`) is the same 80-instruction function: same `(size|kva)&0xffff` check, same `hc 0x14 (0x12, kva, size)`, same `SecReg(3,…)` and `hc 0x15(0x12)` rollback.
4. **The dmem allocator gate is unchanged.** The 14.22 allocator (`0xffffffff805cc730`) still has `cmp r11d,0xf0000000` / `test r12d,0xc000` / `movzx eax,[rcx+0x588]; and al,4`, i.e. the same 64K-alignment rule and the same `proc+0x588 & 4` capability gate.
5. **`hv_iommu_nptxo_load_area_map` is unchanged** in logic (same record coalescing, `0x80` record cap, same `vm_page` PA/prot derivation, same error strings).

**Conclusion for task 5:** Sony did **not** add guest-side validation around the stubs between 14.00 and the later image. If the 14.00 hypervisor NPT bug was fixed in 14.10, the fix is on the hypervisor side, not in `kern_hv.c`/`pmap`/`dmem`.

---

## 7. Probe design (safe, one cold boot, no kernel R/W)

The `0xc0308020` allocator gives a clean **three-way oracle** for whether the hypercall path is open, without any tracing:

| return | meaning |
|---|---|
| `0` (+ `q0` = DMEM addr) | secure branch taken → `hc 0x14` succeeded **and** `SecReg(3)` succeeded |
| `EBUSY` = 16 | secure branch taken → `hc 0x14` attempted, `SecReg`/SVP failed (wrapper returned non-zero) |
| `EINVAL` = 22 | rejected before the hypercall — most likely `proc+0x588 & 4` == 0 |

### probe 251 — dmem secure-allocation gate

```c
/* fd = open("/dev/dmem0", O_RDWR)  -- already proven from WebContent (probe215) */
struct { u64 q0,q1,q2,q3,q4,q5; } a;

/* control: identical args, no secure bit. Must return 0 on a working dmem. */
a = (struct){0, 0, 0x10000, 0x10000, 1, 0};
r0 = ioctl(fd, 0xc0308020, &a);           /* expect 0, a.q0 = DMEM addr */

/* test: secure bit only (0x80000000). */
a = (struct){0, 0, 0x10000, 0x10000, 1, 0x80000000};
r1 = ioctl(fd, 0xc0308020, &a);           /* 0 | 16 | 22 */
err1 = errno;
```

- `r0 == 0` proves the buffer/unit/args are valid, so `r1 == 22` isolates the `proc+0x588 & 4` gate.
- `r1 == 0` or `16` **proves a WebContent process can execute hypercall 0x14 with a user-chosen 64 KiB size** — the core question of this report, answered.
- If `r1 == 0`, immediately try a second allocation with `q2 = 0x80000000` (2 GiB, 64K-aligned) to see whether the wrapper/HV rejects a large length (`22`/`16`/`12`), which is the cheap shape test for the rank-1 lead.
- Cleanup: a successful secure allocation is unmapped by the `hc 0x15` path when the allocating process exits (the `kill`/`process_terminate` ancestry confirmed in §2). Run the probe from a disposable child if possible; one 64 KiB TMR leak per cold boot is otherwise acceptable.

### probe 252 — confirm the pmap/NPT flush path is exercised, not just present

Not an HV probe (nothing to read back), but useful bookkeeping: `mmap(PROT_READ|PROT_WRITE)` → write a page → `mprotect(PROT_READ|PROT_EXEC)` → jump to it. On 14.00 this should drive `pmap_enter` → `0x80db5640` → `hc 0x2b` and the `sceSblAuthMgr*` calls. A SIGSEGV at the jump (rather than the expected execution) would indicate the XO/NPT path refused the page — a different signal from an HV fault.

### probe 253 — dead-stub sanity (cheap, one boot)

Call the wrapper addresses for the dead IDs directly? **Do not.** They require kernel context; from userland they are just text addresses and will fault. Listed here only to record that no userland probe exists for them.

---

## 8. Things this report establishes (and does not)

**Established [C]:**
- 41 real VMMCALL sites, 29 IDs, in one `kern_hv.c` block; one false positive at `0x80657d52` (= 14.22 `0x806581c2`).
- **11 IDs are entirely unreferenced (dead) in both images**: `0xc, 0x1b, 0x1c, 0x1d, 0x1e, 0x20, 0x26, 0x27, 0x28, 0x2c, 0x2e`. The `0x12` wrapper is only reached through a kobj method thunk (`SceHvPerfFlush`), not a direct call.
- `hc 4/0x1f/5` are arg-less and fire on the thread-mode switch; `execve` sets mode 1 and calls `hc 4`.
- `hc 0x2b/0x2d` are `hv_managed_tlb_flush`, driven by the pmap/NPT-XO text path.
- `hc 0x14/0x15` are `hv_iommu_unmap/restore_pt_tmr`; the SVP map path passes `(0x12, kva, size)` straight through with only a 64 KiB alignment check.
- `/dev/dmem` `ioctl(0xc0308020)` hands a fully user-controlled 32-bit flag word to that path; `size` is user-chosen, 64K-aligned; the sole capability gate is `proc+0x588 & 4`.
- No validation was added between 14.00 and 14.22 anywhere in this chain.

**Not established:**
- Whether WebContent's `proc+0x588` has bit 2 set. I found **no explicit setter** for that bit in the image: the only read-modify-write on `+0x588` is `or byte [r12+0x588],0x20` / `and byte [rax+0x588],0xdf`, and no `or/bts/movb` writes bit 2; whole-qword stores of `+0x588` exist but copy an opaque flags word. It is most likely provisioned from the SCE process/authid attributes at exec. Probe 251 settles it.
- Whether the 14.00 HV TMR/NPT handler mishandles a large `size` — needs either a HV dump or probe 251 with escalating sizes.
- The semantics of the dead IDs `0xc,0x20,0x2c,0x2e,0x1b..0x1e,0x26..0x28` (they exist as full, argument-bearing wrappers, so a future build or a runtime-loaded module could re-enable them; `0x2e` in particular takes a pointer and does `lock xadd [rdi]`, which would be the most dangerous if ever wired up).

---

## 9. Source / evidence index

| item | where |
|---|---|
| 42-site scan, ID decode, wrapper listing | capstone over `dump/kernel_1400/kernel_1400.elf` text |
| caller maps (E8/E9/EB + CFI thunks), RELA/data reference sweep | scripts in `/tmp/opencode` (`fn.py`, `graph.py`, `km.py`) |
| decompilation of `0x80db5f40`, `0x80839480`, `0x8083ae90`, `0x80db5640/5770/58b0`, `0x808c0650/0b00`, `0x80781740`, `0x80ec1340/16a0`, `0x80edfaa0/fc50`, `0x80ee00f0/0230`, `0x80703590/3c70/4670`, `0x80e3f530`, `0x804c2f60` | Ghidra, `/tmp/opencode/hv_clean.txt` |
| dmem allocator / ioctl dispatch (`0x805da790`, `0x805cc260`, `0xc0308020`) | `research/.tmp_decomp/a_dmem.txt`, `a_dmem_ioctl2.txt`; re-verified by disassembling `0x805cc260` in both images |
| `/dev/dmem` node, mode, `d_ioctl`, probe215 gate pass | `research/subagent_devices.md`, `research/subagent_dmem_ioctl.md` |
| SVP/TMR strings, `hv_managed_tlb_flush`, `SceHvPerfFlush`, `kern_hv.c` | string refs in `dump/kernel_1400/kernel_1400.elf` |
| 14.00 HV NPT bug (fixed 14.10) | `research/kernel_landscape_1400.md` §1 |
| HV-side validator / canary / RO-segment enforcement | `research/Telegram Dump/PS5_FW_14.22___Overview__Elite-Level_Reverse_Engineering_.pdf` |
| `dump/kernel.elf == dump/kernel_1422.elf` | `sha256sum` = `c2ee77967dfebe3b63d00670b3385ea7b3af264ebf2ff645fdb9ed4ec390b17d` |
