# Structural diff: 14.00 (Sep 9) vs Oct 27 kernel build

**Scope:** static analysis only. Inputs:
`dump/kernel_1400/kernel_1400.elf` (build root J03984597, Sep 9 2026) and
`dump/kernel.elf` (J04018345, Oct 27 2026). Both are 47.6 MB, identical
segment layout. Nothing was committed and no source files were modified.

**Bottom line:** a structural diff is not only possible, it is cheap and highly
reliable. The syscall table is unchanged (735/735 entries, same names and
nargs). At function level **25,571 of 25,974 analysed functions (98.4%) are
instruction-for-instruction identical after address normalisation**. The
remaining 403 functions are dominated by two mechanical source changes (a
0x10-byte struct growth and debug line-number shifts). A small number of real
logic changes were isolated; the most security-relevant is a new 32 KiB length
cap in a Sony USB/HID path, plus a changed address-identity check in the
`netgetiflist` → multicast-join path. A full structural diff is a **go**.

Artifacts (all under `dump/tmp_diff/`, not committed):

| File | Contents |
|---|---|
| `sysent_oct.csv` | Oct 27 syscall table (num, narg, name, thunk, handler) |
| `sysent_1400.json`, `sysent_oct.json` | machine-readable tables |
| `funcs_1400.txt`, `funcs_oct.txt` | Ghidra function lists (entry, size, name) |
| `stage2.pkl` | exact hash matches |
| `fuzzy_pairs2.json`, `fuzzy_good.json` | 386 fuzzy pairs with diffs/scores |
| `fuzzy_diffs.txt`, `interesting.txt` | instruction diffs |
| `dec1400/`, `dec_oct/` | Ghidra decompilation of the reviewed functions |
| `vt_matches.txt` | 464,822 Auto-VT matches (all match sets) |
| `proj_oct/`, `proj_vt/` | Ghidra projects (Oct only; Sep9+Oct for VT) |

---

## 1. Syscall table extraction and diff

### Method

The 14.00 table was previously located at `0xffffffff810aa830` by pattern
scan (stride 0x30: `u32 narg` at +0, `u64 sy_call` at +8). The address given in
the task brief, `0xffffffff810a1fa8`, is **not** the table; it lands in the
middle of unrelated rodata (first qword decodes as `narg=0x8044xxxx`, call=0).
The brute-force scan used here starts from every 8-byte offset in the read-only
segment and keeps the longest run of entries satisfying
`0 <= narg <= 40 && text_base <= sy_call < text_end`:

- 14.00: run of **735** entries at `0xffffffff810aa830`
- Oct 27: run of **735** entries at `0xffffffff810aa950`

The names array was located independently as a 735-element run of qwords into
rodata; both builds place it at the **same address** `0xffffffff8278c280`.
`sy_call` entries are PLT-style `jmp rel32` thunks; the real handler is
obtained by chasing up to 3 `e9` jumps (same convention as
`dump/sysent_map.py`).

Commands used:

```
python3 dump/tmp_diff/find_table.py  dump/kernel_1400/kernel_1400.elf
python3 dump/tmp_diff/find_table.py  dump/kernel.elf
python3 dump/tmp_diff/extract_sysent.py dump/kernel_1400/kernel_1400.elf dump/tmp_diff/sysent_1400.json
python3 dump/tmp_diff/extract_sysent.py dump/kernel.elf              dump/tmp_diff/sysent_oct.json
```

### Result

- **0 name differences**, **0 narg differences** across all 735 entries.
- No syscall added, removed, renamed, or given a different argument count.
- All handler *addresses* moved because the text layout was rebuilt; this is
  relocation, not an interface change. Examples:

| # | name | 14.00 handler | Oct 27 handler |
|---:|---|---|---|
| 3 | read | `0xffffffff806f4a60` | `0xffffffff806f5030` |
| 4 | write | `0xffffffff806f4fc0` | `0xffffffff806f5590` |
| 28 | sendmsg | `0xffffffff8073ab10` | `0xffffffff8073b170` |
| 54 | ioctl | `0xffffffff806f59a0` | `0xffffffff806f5f70` |
| 105 | setsockopt | `0xffffffff8073b4f0` | `0xffffffff8073bb50` |
| 363 | kevent | `0xffffffff8051b830` | `0xffffffff8051bc10` |
| 454 | _umtx_op | `0xffffffff80587480` | `0xffffffff805878a0` |
| 477 | mmap | `0xffffffff80cdd960` | `0xffffffff80cdfef0` |

The complete Oct table is in `dump/tmp_diff/sysent_oct.csv`; the Sep 9 table
remains `dump/sysent_1400.csv`.

---

## 2. Structural matching: methods and measured feasibility

### 2a. Ghidra import + analysis

Ghidra 12.2 (`/opt/ghidra/support/analyzeHeadless`), 20 GB heap, 16 cores /
30 GB RAM host:

- Import + full auto-analysis of the 47.6 MB Oct image: **210 seconds**.
- Import of both images into one VT project (`proj_vt`): under
  **~8 minutes** total including analysis; project is ~510 MB.
- Result: 26,323 functions in Oct vs 26,307 in 14.00. No crashes; the malformed
  `PHDR` (gaps between LOAD segments) is handled by the ELF loader.

This makes full Ghidra Version Tracking feasible, not a multi-hour gamble.
A VT session (`Sep9_to_Oct27`, source `kernel_1400.elf`, destination
`kernel.elf`) was created and Auto-VT with exact-bytes / exact-instructions /
reference correlators **completed successfully in ~5 minutes**. See §2c.

### 2b. Normalised instruction hashing (used for the actual diff)

Ghidra function bodies were exported to `funcs_*.txt`. For each function the
bytes `[entry, entry+size)` were disassembled with Capstone and each instruction
was normalised:

- any 32/64-bit literal ≥ 2^32 → `A` (branch targets, `movabs` addresses);
- the whole displacement inside `[rip+...]` → `[rip+A]`;
- register names and small immediates/struct offsets kept verbatim.

SHA-1 over the normalised sequence gives a layout-independent function hash.
On the 735 syscall handlers this reproduced 729/735 exact matches before any
cross-check, which validates both the disassembler and the normalisation.

Whole-binary result:

- 25,974 Sep 9 functions indexed (size ≥ 5, inside text) and 25,991 Oct ones.
- **25,571 exact hash pairs** = 98.4% of Sep 9 functions.
- 5 hash buckets were duplicated functions; pairing those arbitrarily is safe
  because the bodies are identical.
- 403 Sep 9 functions did not match exactly; a 4-gram inverted index matched
  386 of them to an Oct function (386/403). Adding the VT matches (§2c)
  covers 393/403; the remaining 10 are 18–34-byte stubs consistent with Ghidra
  splitting/padding differences.
- Of the 386 fuzzy pairs, **227 have an identical mnemonic sequence** (only
  operands/layout differ) and 307 have mnemonic-sequence similarity ≥ 0.90.
  After rejecting implausible pairings (size ratio / containment), only 10
  fall below 0.90.

This is more granular and far faster than VT: the whole pass runs in seconds
once the function lists exist.

### 2c. Ghidra Version Tracking cross-check (completed)

Auto-VT (`AutoVersionTrackingScript`, default options: exact bytes, exact
instructions, exact mnemonics, duplicate functions, implied matches, reference
correlators) finished in about 5 minutes. Match-set sizes:

| VT correlator | matches | accepted |
|---|---:|---:|
| Exact Function Instructions | 19,559 | 19,559 |
| Exact Function Mnemonics | 18,663 | 18,663 |
| Exact Function Bytes | 2,412 | 2,412 |
| Combined Function + Data Reference | 10,746 | 10,400 |
| Implied Match | 32,179 | 9,266 |
| Duplicate Function Instructions | 303,216 | 2,743 |
| Exact Data | 52,068 | 52,068 |
| Exact Symbol Name (includes data labels) | 25,979 | 25,979 |

Distinct function entries in text with at least one VT match: **25,464**.
Agreement with the independent hash pass:

- 24,798 of our 25,571 exact pairs also have a VT match; **88.9% chose the same
  destination**. The disagreements are mostly ambiguous duplicate functions
  (VT's duplicate correlator proposes many-to-many), where the exact hash is
  the stronger signal.
- 336 of our 386 fuzzy pairs are covered by VT, and **307 chose the same
  destination** (91%).
- VT matched **343 of our 403 non-exact functions**, confirming they have
  counterparts and are not new/removed code.
- VT independently reproduced the pairings used in §3: `0x80b7bd30 →
  0x80b7d400`, `0x80738c20 → 0x807392b0`, `0x804d6e50 → 0x804d6ff0`,
  `begin_app_mount 0x80c06600 → 0x80c084a0`, `end_app_mount 0x80c0a460 →
  0x80c0c400`.

The run reported "completed successfully with some apply markup errors", i.e.
some comment/label markup items could not be applied; the match database itself
is complete (`vt_matches.txt`, 464,822 rows).

### 2d. Why a byte diff was useless

Normalised-instruction equality is widespread; raw bytes differ because almost
every function moved, so every `call rel32`, `jmp rel32` and `[rip+disp]`
operand changed. That explains the 77.7% text byte difference while 98.4% of
functions are semantically identical.

---

## 3. What changed, and is it security-relevant?

### 3a. Syscall handlers themselves

729/735 handlers have an identical normalised instruction sequence. The six
that differ are all Sony-specific and contain no control-flow/logic changes:

| # | name | change |
|---:|---|---|
| 648 | app_state_change | struct offset `0x140` → `0x150` |
| 670 | aio_init | debug line constants +9 (`0x1323` → `0x132c`, …) |
| 706 | begin_app_mount | struct offsets +0x10, log line numbers |
| 707 | end_app_mount | struct offsets +0x10/+8, log line numbers |
| 726 | get_aio_debug_submit_info | log line numbers +9, field offsets +8 |
| 727 | get_aio_debug_request_info | log line numbers +9, field offsets +8 |

So `ioctl`, `setsockopt`, `sendmsg`/`recvmsg`, `kqueue`/`kevent`, `mmap`,
`mprotect`, `munmap`, `mlock`/`mlockall`, `_umtx_op`, `thr_*` and the AIO
handlers have a normalised-instruction-equivalent entry point. Internal callees
are covered by the whole-binary pass below.

### 3b. Confirmed real logic changes

1. **New 32 KiB length cap before a fixed-buffer copy**
   `0xffffffff80b7bd30` → `0xffffffff80b7d400`.
   14.00 checks `param_4 == global_max` then calls a copy helper; Oct adds
   `if (0x8000 < param_4) return 0x803b0001;` before the same path. The caller
   (`0xffffffff808e1900`) validates USB vendor/product IDs (Sony `0x054c`,
   products `0x0ed0/0x0fa3/0x0ecc`), so this is a Sony USB/HID path, not
   WebContent. It is nonetheless a genuine bounds hardening and the clearest
   security-relevant delta found.

2. **Address-identity check in the `netgetiflist` / multicast-join path**
   `0xffffffff80738c20` → `0xffffffff807392b0` and
   `0xffffffff80cf3cc0` → `0xffffffff80cf62a0`.
   14.00 stores an address-object pointer in a three-slot table and compares
   the stored *pointer* against the caller's pointer. Oct passes the holder
   instead of the pointee and compares the first field of the stored object
   with the first field of the new one. Effect: two distinct objects that
   denote the same address are now treated as the same membership (dedupe),
   and the refcount/link update is unchanged. This looks like a double-join /
   refcount fix. Reachability: syscall 125 `netgetiflist` →
   `0x8088f020` → `0x8088e5f0` (contains a `"copyout"` string) →
   `0x80738c20`. Worth dedicated review; not enough evidence here to call it a
   CVE fix.

3. **PSLINK null-pointer hardening**
   `pslinkService_v1Headset_reqHdlr` (`0xffffffff80c5fd60` → `…80c62270`) and
   `pslinkService_v2Headset_reqHdlr` (`0xffffffff80a52660` → `…80a530f0`)
   add `if (pClient == NULL) return 0x803b0001` with a new
   `"Fail to get pClient for service handle"` message. Defensive, not a
   memory-safety fix.

4. **`psp_mbox_map_tmr` timer-ID validation widened**
   `0xffffffff804c2f60`: 14.00 accepted `id <= 10` with mask `0x642`
   (IDs 1, 6, 10); Oct accepts `id < 0x25` with mask `0x1000000642`
   (IDs 1, 6, 10, 32). This is an interface extension to the secure
   processor mailbox, not a sandbox surface.

5. **Interface ioctl handler: `0x8004501d` removed**
   `0xffffffff80a3b080` → `0xffffffff80a3be10` (network `ifioctl`-style
   dispatcher for `_IOC` group `0x50`). The 14.00 case for
   `0x8004501d` is gone; only `0x80045010` and `0x8004501e` remain. Attack
   surface is reduced. Other changes in this function are if-chain
   reordering caused by that removal.

6. **HID/PSLINK request-enum extensions (functional)**
   - `0xffffffff808a6060` → `0xffffffff808a7310`: `switch` gains `case 0xe`
     (HID dispatcher, uses ioctl `0xc0184853`).
   - `0xffffffff80550620` → `0xffffffff80550980`
     (`pslinkHidApp_headset_transferRequest`): request type `0xe` added.
   - `0xffffffff80cc9e10` → `0xffffffff80ccc390`
     (`pslinkHidApp_controller_transferRequest`): DFU sub-command
     `0x21` → `0x23`, new updater path.
   - `0xffffffff805f1b80` → `0xffffffff805f2060`
     (`pslinkHidApp_populateDeviceInfo`): copies two more bytes, enum tables
     extended from 11 to 15 entries.
   - `0xffffffff80edfa40` → `0xffffffff80ee3190`: special-cased ID range
     shifted from `0x24..0x27` to `0x26..0x29`.

7. **VM wiring/fault loop restructured, index remap added**
   `0xffffffff804d6e50` → `0xffffffff804d6ff0` (called by `mlock`/
   `mlockall`; contains `"suspended entry %p [%#lx, %#lx)"` and the page-wire
   state machine at `+0x60`). The loop over map entries was reorganised
   (`while(true) { ... if ((flags & 0x40100) != 0) break; ... }`) and an enum
   remap was added:
   `id 5..7 → 1..3`, `id 10 → 0`. The same remap appears in
   `0xffffffff804cd680`, `0xffffffff804dddb0`/`0xffffffff804ddcd0` and the
   `0xffffffff80edfa40` range shift, so it is a coherent enum renumbering
   (IDs 5–7 now alias 1–3), not a one-off. No check was removed, but this is
   the one WebContent-adjacent code change that could not be reduced to
   offsets/line numbers; it deserves a source-level review.

### 3c. Mechanical changes (not security)

- **Struct growth:** repeated `imul reg, reg, 0x8c0` → `0x8d0` and field
  offsets `0x118→0x128`, `0x120→0x130`, `0x140→0x150`, `0x28→0x30`,
  `0x1d8/0x27c → 0x1ec`. A per-entity structure grew by 0x10 bytes; this
  cascades through roughly 200 functions (VM, app manager, scheduler).
- **Debug line numbers:** `mov edi/edx, 0x…` constants shift by small amounts
  (`+9`, `-4`, `+0x18`, …) in PSLINK and AIO logging/assert paths.
- **Message text:** `"PASID"` → `"VMID"` in a vmspace panic string; no logic.

### 3d. Reachability note

Among handlers that directly call a changed function, the WebContent-relevant
ones are `munmap`, `mprotect`, `mlock`, `mlockall`, `netgetiflist`, `aio_*`,
`mmap` (indirect) and `_umtx_op`-adjacent paths. `munmap` and `mprotect` differ
only in log-line constants; the AIO handlers differ only in struct
offsets/line numbers. `mlock`/`mlockall` reach the restructured VM wiring loop
of §3b.7. Only `netgetiflist` shows a semantic change at the address-comparison
level (§3b.2).

---

## 4. Go / no-go

**GO for a full structural diff.** Recommended recipe:

1. Import both programs into a scratch Ghidra project (proven: ~3.5 min/image,
   20 GB heap, no failures). Do not touch the existing 14.00 project.
2. Use the normalised-hash pass (seconds) as the primary function matcher; it
   already resolves 98.4% exactly and gives per-function diffs.
3. Use Ghidra Version Tracking as a cross-check for the residual 403
   functions and for data/pointer-table matches. Auto-VT with implied matches
   and reference correlators is the right configuration; measured runtime is
   ~5 minutes.

Caveats to carry into a full run:

- No symbols: role attribution relies on strings, callers and known syscall
  entry points.
- Ghidra splits/merges a few functions differently between builds; 10 tiny
  orphans (18–34 bytes) remain unpaired after hash + VT, all consistent with
  padding/split artifacts, none in a security-sensitive handler.
- The normalisation masks 64-bit immediates, so a changed 64-bit constant
  (as opposed to a 32-bit bounds value) could be missed; no such case was seen
  in the reviewed set.
- Data/rodata were not structurally matched. Function-pointer tables
  (`cdevsw`, `protosw`, `pr_usrreqs`, `sysent`-like arrays) move, so a full
  data diff is the remaining piece if pointer-table reachability must be
  proven.
- VT cross-check: the `Sep9_to_Oct27` session finished in ~5 minutes; it
  agrees with the hash pass on 88.9% of exact pairs and 91% of fuzzy pairs and
  covers 343/403 of the residual functions (§2c).

**Cost estimate for a repeatable full run:** ~10 min Ghidra import/analysis for
both images, <1 min hash matching, ~5 min Auto-VT, plus manual review of the
~30 functions that survive filtering (as done here). This is well within a
single working session.
