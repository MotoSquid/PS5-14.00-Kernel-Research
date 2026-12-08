# Static double-fetch / TOCTOU audit — PS5 14.00 WebContent syscall surface

**Status:** read-only static subagent report, 2026-12-06. No hardware, no console, no
commits/pushes/uploads. Only this file was written. All addresses are unslid VAs in
`dump/kernel_1400/kernel_1400.elf` (build `J03984597`, Sep 9 2026); `VA→file = VA −
0xffffffff80200000`. Sysent: `dump/sysent_1400.csv`. Reachability: the 326 syscall
numbers in `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js`, closed over the
`callees` graph in `dump/ghidra_out/functions_full.csv` to depth 6. Ghidra C was used as a
hint; every load-bearing instruction below was re-read with capstone 5.0.7.

---

## Verdict

**No double-fetch / TOCTOU on the WebContent-reachable syscall surface yields a kernel
write, an arbitrary free, or a type confusion.** The code is, unusually, careful about
this: variable-length user data is almost always snapshotted into a kernel buffer and the
*snapshot* is used for the memory-safety decision.

Two genuine same-address double fetches exist, and neither is a memory-safety bug:

* **`blockpool_batch` 657** — a descriptor that terminates an `op==2`/`op==4` run is
  fetched twice from the same user address (`0x80bb87c4` / `0x80bb8ca8` in the helper,
  then `0x80bb8321` in the caller). The second value is only used to select a helper, and
  every helper re-validates address and length against the kernel vm_map entry that was
  looked up from descriptor 0. It is a redundant re-read, not a check/use split.
* **`dynlib_process_needed_and_relocate` 599** — the same user pointer is copied 8 bytes
  as a header (`0x805555dc`) and then as a body (`0x80555663`), but the body length is the
  header value already snapshotted and bounded to `≤0x20`.

No candidate is worth a hardware run.

---

## 0. Method and enumeration (reproducible)

1. **Helpers re-confirmed.**
   * `copyin` `0xffffffff80460eb0`: `copyin(uva=rdi, kva=rsi, n=rdx)`; rejects
     `uva+n ≥ 0x800000000000`, masks `uva &= 0x7fffffffffff`, `stac; rep movs; clac`
     (`0x80460f2d..0x80460f4a`).
   * `copyinstr` `0xffffffff80461530` (same prologue, NUL-scanned).
   * Direct user readers: `fuword64 0x80461080`, `fuword32 0x804610f0`, `fuword16
     0x80461160`, `fubyte 0x804611d0/0x804612c0`; writers `suword64 0x80461350`,
     `suword32 0x804613c0`, `subyte 0x804614b0`; atomic `casuword32 0x80460f90`,
     `casuword64 0x80461000`.
2. **The syscall `uap` is kernel memory — so dual reads of `param_2[n]` are NOT double
   fetches.** The syscall entry stores the six argument registers into the kernel
   trapframe (`0x8045fb44`–`0x8045fb5c`), and the dispatcher passes a *kernel-stack*
   address to the handler (`lea rsi,[rbp-0x88]` at `0x805f80cc`, `call r12` at
   `0x805f80d6`). Handlers then read `[rsi+off]` directly (e.g. `0x806f4a8a`). Any
   attacker-mutable state must therefore arrive through a *pointer argument* and be
   fetched with copyin/fuword — which is the only class audited below. (This matches
   `subagent_vm_mmap.md` §1.)
3. **Corpus scan (disassembly, not decomp naming).** Every function in
   `functions_full.csv` was disassembled from its recorded entry/size and its calls to
   `copyin`/`copyinstr` were counted:
   * **324** functions call `copyin`/`copyinstr` at least once; **73** call them ≥ 2
     times.
   * Of the 73, **31 are reachable (depth ≤ 6) from the 326 stub syscalls**. All 31 are
     triaged in §2/§3. (The reach file `syscall_reach_offline.csv` only goes to depth 3
     and lists 28 of them; the depth-6 closure adds `0x807aefe0` and confirms no other
     multi-copyin callee is missed.)
   * **140** reachable functions call copyin at least once. Only **5** also perform a
     *direct* user read (`fu*`): `execve` (`0x808edf10`, gated), select core
     (`0x806f5fb0`, validation only), and the umtx exit walkers
     (`0x80591450`, `0x8058e780`, `0x8058ed50`, atomic futex reads).
4. **Duplicate-source / duplicate-destination scan.** A regex over all 3 480 decompiled
   functions looked for two `copyin`/`copyinstr` calls with the same first-argument
   expression and for two calls writing the same destination. It produced 20 source and
   11 destination candidates; after reachability filtering the only same-pointer,
   same-buffer pairs are §2.1 and §2.2 (and exclusive `switch` arms in the gated Sony
   handlers).
5. **14.00→14.22 diff cross-check.** None of the double-fetch sites changed around the
   `copyin` (`dump/tmp_diff/fuzzy_diffs.txt` has no `80460eb0`/`80461530` edits;
   `0x805b8ae0` appears in `interesting.txt` only for a struct-offset shift
   `[rax]→[rax+8]`). No post-14.00 fix points at a double fetch here.

---

## 1. Ranked candidates

Reachability: **C** = stub present + no credential gate at/near the handler;
**G** = stub present but credential/boot-mode gated; **X** = not in the stub set.
Confidence is in the *double-fetch mechanism*, not in exploitability.

| # | syscall | handler | double-fetch mechanism | sink | Reach | Confidence | Real memory-safety bug? |
|---:|---|---|---|---|---|---|---|
| 1 | `blockpool_batch` 657 | `0x80bb80d0` | terminating `op==2/4` descriptor fetched by run helper (`0x80bb87c4`/`0x80bb8ca8`) then re-fetched by caller (`0x80bb8321`) from the same address | op selects map2/unmap2/map/… helper; each re-validates addr/len against the **kernel** vm_map entry from descriptor 0 | **C** (stub 657; no cred check; needs `blockpool_open` 653 + `blockpool_map` 654, both stubbed) | **PROVEN** double fetch | **No** — second value re-validated; no unchecked write/free |
| 2 | `dynlib_process_needed_and_relocate` 599 | `0x80555280` → `0x805554c0` | same user pointer copied 8 B as a header (`0x805555dc`) and then as a body (`0x80555663`); body length = the header value | `copyin(local_50, local_b8, size)` into a 0x20 B zeroed frame | **C**-ish (no explicit cred check; requires dynamic-loader context) | **PROVEN** same-pointer two-copy | **No** — size snapshotted (`≤0x20`) and destination is 0x20 B |
| 3 | `select` 93 / `pselect` 522 | `0x806f5fb0` | fd-set bytes above `fd_nfiles` read with `fubyte` (`0x806f6061/60d1/613c`) for validation, then the *clamped* fd-set range is `copyin`'d (`0x806f624e/6311/63e9`) | none (the two ranges are disjoint by construction) | **C** | **PROVEN** two-access pattern | **No** — validated `[min(nfds,fd_nfiles+1), nfds)` ≠ copied `[0, min(...))` |
| 4 | `__sysctl` 202 | `0x80760b70` | `copyin(oldlenp,&local_e0,8)` (`0x80760cbc`) then `copyout(&local_100,oldlenp,8)` (`0x80760f2a`) to the same address | sysctl tree walk uses the **snapshot** `local_e0` | **C** | **PROVEN** re-access | **No** — second access is a fixed 8 B write of a size back to the same word |
| 5 | `fcntl` 92 | `0x80936170` | `struct flock` copied in (`0x80936204/a0`) then copied out (`0x80936c1b`) to the same pointer | `VOP_ADVLOCK` on the kernel copy | **C** | **PROVEN** re-access | **No** — copy-out size equals copy-in size (0x18/0x20), snapshot drives the VOP |
| 6 | `execve` 59 | `0x808edf10` | `copyinstr(filename)` then per-arg `fuword64` argv + `copyinstr` each string | builds `argv`/`envv` for exec | **G** — `cred bit 62` required at `0x808edf10` prologue | **PROVEN** repeated user reads | **No reach**; and lengths are per-string bounded |
| 7 | `thr_exit` 431 / `exit` 1 (umtx robust-list) | `0x805875d0` → `0x80591450` → `0x8058e780`, `0x8058ed50` | user futex word read with `fuword32` then CAS with `casuword32` | updates user futex word only (`< 0x800000000000` enforced by helper) | **C** | **PROVEN** read+CAS | **No** — atomic user-space protocol; cannot write kernel |
| 8 | `ipmimgr_call` 622 | `0x809eb760` + backends | header copied once (`0x809ec5d0`); backends copy user arrays through pointers **inside the snapshot** (`0x804c83e0`, `0x804c9720`, `0x804ca320`, `0x80caf1c0`, `0x80cad260`) | per-command backend | **G** — authid allow-lists (`808110a0/fd0/1060/e0`) | **PROVEN** nested copies, not re-reads | **No** — all arrays ≤ 10×0x18 / 10×0x10 into exact-size frames |
| 9 | `ampr_ctrl_debug` 721 / `workspace_ctrl` 722 | `0x8084e800` / `0x8085bbd0` | same stack slot reused across exclusive `switch` arms (8/0x18, 0x10/0x20/0x30 …) | fixed per-command work | **G** — bit-62 (`80810f20`) / devkit (`80d2d1c0`,`80d2d1e0`) | **PROVEN** no same-arm double read | **No** |
| 10 | `mdbg_service` 601 | `0x80eca4a0` | header (`0x18`) then nested body pointers (`0x40`, `0x480`, `0x1000`, `uVar18<<3`) | debug service | **G/dead** — requires `proc+0x568` mdbg context; prior audits call it lethal | **PROVEN** nested copies | **No** in the double-fetch sense; sizes fixed or capped |

Everything else in the 31 reachable multi-copyin functions is a fixed-size pair
(`thr_new` 455, `sysarch` 165, `sigtimedwait` 345, `ppoll` 690, `settimeofday` 122,
`aio_suspend` 315, `aio_multi_wait` 663, `dynlib` 599) or a validation-only pair
(`select`).

---

## 2. Candidate detail with instruction evidence

### 2.1 `blockpool_batch` 657 — real double fetch, benign  *(rank 1)*

Handler `0xffffffff80bb80d0`. Entry checks `args[3]==0` (`cmp dword [rsi+0x18],0`,
`0x80bb80f5`) and reads `n=args[1]` (`movsxd r13,[rsi+8]`, `0x80bb8137`). It takes the
vm_map lock, does **one** `vm_map_lookup_entry` from descriptor 0, then loops.

Descriptor is 0x20 B at `[rbp-0x58]` (`local_60`): `+0 op`, `+4 must 0`, `+8 addr`,
`+0x10 len`, `+0x18 mode`, `+0x19 prot`.

* Pre-loop fetch of descriptor 0: `copyin(rdi=args[0], rsi=[rbp-0x58], 0x20)` at
  **`0x80bb818b`**.
* Loop dispatch reads the op from that same buffer (`mov eax,[rbp-0x58]`, `0x80bb8239`;
  `dec/compare/jmp table`, `0x80bb8244..0x80bb825d`).
* For `op==2` the run helper `0xffffffff80bb8520` is called with
  `param_5 = &[rbp-0x58]` (`lea r8,[rbp-0x58]`, `0x80bb82ce`) and
  `param_6 = &[rbp-0x38]` (`lea r9,[rbp-0x38]`, `0x80bb82d2`).

Inside `0x80bb8520`:

```
80bb8546  mov [rbp-0x58], rsi        ; param_5 saved into its own frame slot
80bb854e  mov rbx, r8                ; rbx = param_5  (== caller local_60)
80bb8567  mov rdi, [r9]              ; next = *param_6
...
80bb8798  cmp r14, [rbp+0x10]        ; next == end ?
80bb87c4  call copyin                ; copyin(r14, rbx=param_5, 0x20)   <-- fetch #1
80bb87d5  cmp dword [rbx], 2         ; terminating op must be 2 to continue
80bb87d8  jne 0x80bb88f7             ; stop
...
80bb89c1  mov rax, [rbp-0x90]        ; saved param_6
80bb89cf  mov [rax], r14             ; *param_6 = address of terminating descriptor
```

(The `op==4` helper `0x80bb8ab0` is identical in shape: `r15=r8=param_5`, fetch at
**`0x80bb8ca8`**, `*param_6 = r13` at `0x80bb91e6`.)

Back in the caller, the returned next pointer is loaded and the **same address is fetched
again**:

```
80bb82db  mov r13, [rbp-0x38]        ; r13 = next returned by helper
80bb82f5  cmp r13, [rbp-0x88]        ; == end ?
80bb831a  mov rdi, r13
80bb8321  call copyin                ; copyin(r13, [rbp-0x58], 0x20)   <-- fetch #2
```

So the terminating descriptor is copied twice from the same user VA into the same 0x20 B
kernel stack slot. **PROVEN.**

**Why it is not a memory-safety bug.** Fetch #1 is used for exactly one decision
(`op==2`? continue : stop). Fetch #2 reloads the whole descriptor, and the caller
dispatches it to `helper_map` `0x80bb83f0`, `helper_map2` `0x80bb8520`, `helper_unmap`
`0x80bb8a20`, `helper_unmap2` `0x80bb8ab0`, or `helper_move` `0x80bb9330`. Every one
re-checks `param_3 ≤ addr < param_4` and `len ≤ param_4-addr`, where `param_3/param_4`
are `entry->start/end` from the kernel `vm_map_lookup_entry` performed on descriptor 0
(`0x80bb81c1`). There is no value that fetch #1 validated and fetch #2 uses unchecked.
The only slips in this function are already-reported and independent of the re-fetch:
the one-shot entry lookup means later descriptors are checked against entry 0
(`blockpool_analysis.md` §3.4/§4), and the page-array index ignores `entry->offset`.
This report does not re-claim those.

### 2.2 `dynlib_process_needed_and_relocate` 599 — same-pointer header+body, safe  *(rank 2)*

Handler `0x80555280` has no explicit cred check; it requires a dynamic-loader context
(`proc+0x3e8`, `proc->…+0x148 != 0`), which WebContent (dynamically linked) plausibly
meets. It calls `0x805554c0`, which:

```
805555b9  ... copyin(rdi=r14=local_50, rsi=[rbp-0x30], rdx=8)   at 0x805555dc  ; header
8055560f  mov r14, [rbp-0x30]                                   ; size snapshot
80555613  cmp r14, 0x21 ; jb ...                                ; size < 0x21
80555656  lea rsi, [rbp-0xb0]                                   ; 0x20 B zeroed frame
8055565d  mov rdi, r15 = local_50
80555663  call copyin                                           ; body, rdx = r14
```

The same user pointer is copied twice (the second copy overlaps the first), but the
second size is the **snapshot** `r14` taken by the first copy, already bounded to
`≤0x20`, and the destination was `bzero`'d for 0x20 bytes. A racing mutation of the
8-byte size field cannot change `rdx` for the body copy. **PROVEN safe.**

The other pointer fetched nearby (`0x805555ac`, `copyin(local_b0, td+0xcd0, 4)`) is a
different user pointer taken from the same snapshot and is a fixed 4-byte copy.

### 2.3 `select` 93 / `pselect` 522 — validation and copy are disjoint  *(rank 3)*

`0x806f5fb0` first reads user fd-set bytes with `fubyter` in three places
(`0x806f6061`, `0x806f60d1`, `0x806f613c`) **only when `nfds > fd_nfiles+1`**, starting at
`uVar21 = min(nfds, fd_nfiles+1)` and scanning up to `nfds`. It then `copyin`s the fd sets
with size `ceil(min(nfds, fd_nfiles+1)/64)*8` (`0x806f624e`, `0x806f6311`, `0x806f63e9`).
The byte ranges are disjoint: the fubyte loop covers `[min(nfds,fd_nfiles+1), nfds)`, the
copyin covers `[0, min(nfds,fd_nfiles+1))`. Mutating a byte between the two accesses
cannot change a copied byte that was validated. **PROVEN no overlapping fetch.**

### 2.4 `__sysctl` 202 / `fcntl` 92 — re-access, not re-validation

* `__sysctl` `0x80760b70`: `copyin(name, &local_98, namelen<<2)` `0x80760bd6`;
  `copyin(oldlenp, &local_e0, 8)` `0x80760cbc`; the tree walk validates/copies using the
  snapshot `local_e0`; `copyout(&local_100, oldlenp, 8)` `0x80760f2a` writes the final
  size back. The write-back is fixed 8 B and does not use a re-read length.
* `fcntl` `0x80936170`: `copyin(flock, &local_288/&local_2a0, 0x20/0x18)`
  (`0x80936204`/`0x809362a0`); `VOP_ADVLOCK` runs on the kernel copy; then
  `copyout(&local_288/&local_2a0, flock, 0x20/0x18)` (`0x80936c1b`). Copy-out size equals
  copy-in size and is fixed by the command, not by user data.

### 2.5 Gated multi-copyin handlers (721 / 722 / 601 / 622)

* `ampr_ctrl_debug` `0x8084e800`: cases 1/2 call `80cf25f0`/`80cf2630`; cases 3/4/5
  require `80810f20(cred)` (bit 62). Each case uses the same stack slot with a different
  *fixed* size (8 or 0x18); no case re-reads the same pointer after validating a size.
  Case 5 even `copyout`s the modified 0x18-byte struct back to the same pointer
  (`0x8085a910`) after use.
* `workspace_ctrl` `0x8085bbd0`: `if (80d2d1c0()==0 && 80d2d1e0()==0) return 1` — retail
  (non-devkit) is denied. The 16 `copyin`s are distributed across exclusive `switch`
  arms with exact per-command sizes; `case 5`'s `count<<3` is forced into `[1,0x400]`
  (prior `audit_sony_buffers.md` re-verified the inverted-looking predicate).
* `mdbg_service` `0x80eca4a0`: 16 `copyin`s, but every arm copies a header once and then
  copies *pointers contained in the snapshot* with fixed sizes (`0x40`, `0x480`, `0x1000`)
  or a size bounded in the snapshot (`uVar18<<3` with `uVar18` checked). It needs the
  `proc+0x568` mdbg context; prior audits classify it gated/dead.
* `ipmimgr_call` `0x809eb760`: `FUN_809ec5d0(args[6], local_78, len≤0x40)` copies the
  command header once (`0x809ec5d0` is a `copyin` wrapper). Backends then read arrays
  through pointers *inside* `local_78`; all array copies are into exact-size frames
  (`10×0x10 = 0xa0` at `0x804c83e0`, `10×0x10 = 0xa0` at `0x804c9720`,
  `10×0x18 = 0xf0` at `0x804ca320`, `10×0x18 = 0xf0` at `0x80caf1c0`). Command entry is
  authid-gated.

### 2.6 `execve` 59 and the umtx exit paths

* `execve` `0x808edf10` starts with `FUN_80810f20(cred)` and branches to error when the
  bit-62 credential is absent; the renderer does not have it (consistent with
  `subagent_remaining_syscalls.md`). Its repeated user reads (`fuword64` argv at
  `0x808ee108/18c/1d3/251`, `copyinstr` per string at `0x808ee05f/15e/227`) are real but
  unreachable.
* The thread/process-exit umtx walkers (`0x80591450`, `0x8058e780`, `0x8058ed50`, and
  `0x805875d0`) read a user futex word (`fuword32`) and then `casuword32`/`suword32` on
  the same user VA. This is the futex protocol: the compare-and-swap is deliberately
  race-tolerant, and the helpers reject any address `≥ 0x800000000000`, so the CAS can
  never target kernel memory. No kernel write/free results.

---

## 3. Explicitly eliminated (what this audit did *not* find)

* **Any double `copyin`/`copyinstr` of the same address with a re-read size.** The only
  two same-pointer pairs are 657 (benign) and 599 (size snapshotted). All other reachable
  multi-copyin functions copy different uap pointer arguments or live in exclusive
  `switch` arms.
* **Any `copyin`-then-direct-read (`fuword`) of the same buffer used for a decision.**
  Only `execve` (gated), `select` (disjoint), and umtx (atomic user-only).
* **Any user-controlled size reused after a first validation.** Every variable
  `copyin`/`bcopy` size in the reachable set is either constant, an exact cap from a
  kernel uap field, or a value snapshotted by an earlier copy and re-checked before the
  fixed-size destination is used. Spot-verified bounds: `sysarch` 165 (`≤
  cpu_max_extended−0x200`), `cpuset_setaffinity` 488 (`setsize 8..16`), `thr_new` 455
  (`size < 0x69` into 0x68), `aio_suspend` 315 (`nent ≤ 0x10`, `n<<3`), 622 backends
  (`count < 0xb`, exact 0xa0/0xf0 frames).
* **Any `suword`/`copyout` to a user pointer embedded in a kernel object that the user
  can turn into a kernel write.** `copyout`/`suword` helpers reject addresses `≥
  0x800000000000`; the only stored-user-pointer writes found (e.g. `apr_wait` 703,
  `mdbg` context) are fixed 4/8-byte user writes and are already documented.
* **Post-14.00 fix evidence.** The 14.00→14.22 structural diff contains no
  `copyin`/`copyinstr` changes at any candidate; `0x805b8ae0` differs only by a 0x8
  struct-offset shift.
* **The two remaining multi-copyin callees** reachable only through `execve` 59 and
  `dynlib_process_needed_and_relocate` 599 — `0x80596fd0` (six fixed 1/4/4/4/8/4-byte
  fetches) and `0x80d547b0` (three fixed 8/4/8-byte fetches into fixed frames) — read
  fields of loader/relocation records. Their sizes are instruction constants, not user
  lengths, so they cannot overflow a destination even if the record changes between
  reads. 59 is additionally bit-62 gated.

Adjacent findings are deliberately **not** re-reported: the blockpool entry-0
stale/OOB analysis (`research/blockpool_analysis.md`), the `aio_multi_delete` handle
TOCTOU/UAF (`research/lapse_analysis.md` and the `subagent_aio_*` series), the
`budget_get`/VM-stats bit-62 length paths (`research/subagent_taint_sweep.md`), and the
HID 0x8000 `.bss` overflow (`research/subagent_1400_diff_deltas.md`). None is a
user-buffer double fetch.

---

## 4. Single best candidate and probe design

**Best candidate: `blockpool_batch` 657** (`0xffffffff80bb80d0`). It is the only
instruction-level double fetch that is reachable, ungated, and copies the same user
address twice into the same kernel buffer. It is nevertheless **not exploitable**: the
second copy's only consumer re-validates the address and length against the kernel vm_map
entry resolved from descriptor 0, so there is no unchecked sink.

*Reachability to confirm on hardware:* syscall 653 `blockpool_open` and 654
`blockpool_map` are both in the libkernel_web stub set, and `0x80bb80d0` has no
credential check at entry (`cmp dword [rsi+0x18],0` at `0x80bb80f5`, then straight to the
vm_map lock). The only precondition is a `vm_object` of type 0x0b created by
`blockpool_open`/`blockpool_map`; whether the retail sandbox permits those two calls is
the one unmeasured step.

**Probe (optional; non-destructive; cannot yield a primitive).** If someone insists on
seeing the window:

1. `fd = blockpool_open(0)` (653); map a 64 KiB-aligned range with
   `blockpool_map(base, 0x10000, prot, flags, 0)` (654) — check return 0. This establishes
   a type-0x0b entry.
2. Build an `op==2` run descriptor array in user memory, 0x20 B each:
   `{op=2, 0, addr=base, len=0, mode=0, prot=0}`. `len=0` makes every helper a no-op
   (`helper_map2` skips `FUN_80bb6710`/`80bb6400`; `helper_map` returns 0), so no mapping
   or page state changes.
3. Terminating descriptor `desc[k] = {op=1,0,base,0,0,0}` (also a no-op at `len=0`).
4. Second thread flips `desc[k].op` between 1 and an invalid value (e.g. 6) in a tight
   loop; main thread calls `blockpool_batch(descs, count, &out_cnt, 0)` (657) repeatedly.
5. Oracle: with `len=0`, the only observable is the return/`out_cnt`. A success where
   `desc[k].op==6` at syscall entry (which would make the outer dispatcher return
   `EOPNOTSUPP` if it read that value) is consistent with the dispatcher's copy seeing
   the flipped value; combined with the static two-call sequence it confirms the window.
   It cannot by itself distinguish "two fetches" from "one late fetch", which is why the
   static evidence, not the probe, is the proof. Keep `count ≤ 4`; the handler holds only
   the vm_map lock and performs no page work with `len=0`.

Even a positive oracle proves only the redundant re-read. **Recommendation: do not run
it.** The static argument already closes the bug class, and console time is better spent
on the WebKit IPC decode lane (where the APNG/Canvas issues actually live).

---

## 5. Honest limitations

* The scan is call-graph based (depth 6 over `functions_full.csv`); user values passed
  through a wrapper chain deeper than that, or through an indirect call not present in
  the Ghidra `callees` column, would be missed.
* "Reachable" here means "has a libkernel_web stub and no gate at the handler entry".
  Two candidates (599, 657) depend on process state (`dynamic loader context`,
  `type-0x0b mapping`) that was not measured on retail; that affects reachability, not
  the safety verdicts, which are local to the handler.
* The negative result is for the **double-fetch/TOCTOU-of-user-buffer** class. It does
  not re-assert the cleanliness of the whole syscall surface; the prior lane reports
  remain authoritative for length/refcount/lifetime bugs.
