# PS5 14.00 Calibration Attempt Log

## Working Calibration (passes drift checks, loads POC)
- **early_string_index: 1511, early_dash_index: 1511** — consistently passes calibration, loads `SPLIT_TARGET` + POC

## Calibration Attempts (chronological)

| Attempt | early_string_index | early_dash_index | stage_bias_cells | winner_anchor | Result |
|---------|-------------------|------------------|------------------|---------------|--------|
| 1 (initial) | 1507 | 1508 | 11 | 40 | `DIRECT_DASH_INDEX_DRIFT\|got=1514\|want=1512` |
| 2 | 1511 | 1514 | 11 | 40 | `CAL_INDEX_DRIFT\|got=1520\|want=1517` |
| 3 | 1514 | 1517 | 11 | 40 | `DIRECT_DASH_INDEX_DRIFT\|got=1516\|want=1521` |
| 4 | 1512 | 1515 | 11 | 40 | `CAL_INDEX_DRIFT\|got=1517\|want=1519` |
| 5 | 1513 | 1516 | 11 | 40 | `CAL_INDEX_DRIFT\|got=1517\|want=1523` |
| 6 | 1518 | 1515 | 11 | 40 | `CAL_INDEX_DRIFT\|got=1517\|want=1523` |
| 7 | 1511 | 1510 | 11 | 40 | `DIRECT_DASH_INDEX_DRIFT\|got=1516\|want=1520` |
| 8 | 1507 | 1510 | 11 | 40 | `CAL_INDEX_DRIFT\|got=1517\|want=1513` |
| 9 | 1517 | 1516 | 11 | 40 | `CAL_INDEX_DRIFT\|got=1517\|want=1523` |
| 10 | 1511 | 1515 | 11 | 40 | `DIRECT_DASH_INDEX_DRIFT\|got=1515\|want=1519` |
| **11 (WORKING)** | **1511** | **1511** | **11** | **40** | **Passes calibration, loads POC** |

## Offset Changes Attempted

### lk_errno (libkernel errno offset)
| Value | Source | Result |
|-------|--------|--------|
| 0x2e10 | GitHub repo (verified against dump) | `LK_BASE` failure — libkernel_base=0x823808a80 not page-aligned |
| 0x3890 | Computed from LK_DEBUG (errno_ptr=0x82380b890) | **Correct value** — libkernel_base=0x823808000 page-aligned; passed LK_BASE but OOM before ROUNDTRIP_GATE |
| 0x2e00 | 14.10 value (shared WebKit) | Pending test |

### Other offsets
- All WebKit offsets (wk_*) unchanged — verified against Neko.1400
- lk_close: 0x450 (unchanged)
- lk_notify: 0x1bf90 (unchanged)

## Attempt 12: lk_errno=0x2e00 (14.10 value)
- `READER` emitted: module=0x803f2c000
- `STAGE_LOCATED` works
- **FAILS**: `LK_BASE` — libkernel_base not page-aligned
- Need `LK_DEBUG` beacon to see errno_ptr value

## Attempt 13: lk_errno=0x2e10 (repo verified value)
- `READER` emitted: module=0x83d904000
- `STAGE_LOCATED` works
- **FAILS**: `LK_BASE` — libkernel_base not page-aligned
- Need `LK_DEBUG` beacon to see errno_ptr value

## Attempt 14: lk_errno=0x3890 (computed from LK_DEBUG beacon)
- `LK_DEBUG` beacon captured: `errno_ptr=0x82380b890|lk_errno=0x2e10|libkernel_base=0x823808a80|page_aligned=0|in_lib=1`
- **Correct lk_errno = 0x3890** (errno_ptr 0x82380b890 - page_aligned_base 0x823808000 = 0x3890)
- Updated offsets/14.00.js to lk_errno: 0x3890
- **Expected**: LK_BASE passes (libkernel_base=0x823808000 page-aligned, in_lib=1)
- **Risk**: OOM during native stage (same as Attempt 12) — may need STAGE_SIZE/ROP adjustments

## Attempt 15: lk_errno=0x3890, early_dash_index=1517, STAGE_SIZE=0x4000
- First run: OOM during native stage (page reload)
- Second run: `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=1518|want=1517`
- **Fix**: Updated early_dash_index to 1517 (matching want=1517 from drift)
- **Fix**: Reduced STAGE_SIZE from 0x8000 to 0x4000 to mitigate OOM
- Need to test again

## Attempt 16: lk_errno=0x3890, early_dash_index=1521, STAGE_SIZE=0x4000
- Previous drift: `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=1515|want=1521`
- WINNER beacon showed `dashIdx=1521` — calibration must match this
- **Fix**: Updated early_dash_index to 1521
- Need to test again

## Attempt 17: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x4000
- Drift analysis: CTX_SCAN `hits=1515` is consistent; drift check expects `early_dash_index + 4 = 1515` → `early_dash_index=1511`
- WINNER `dashIdx` varies with `tableOff` (0x34e0→1515, 0x3300→1517, 0x34e0→1521, 0x34e0→1525) but CTX_SCAN stays at 1515
- **Fix**: Reset to working calibration from Attempt 11: early_string_index=1511, early_dash_index=1511
- STAGE_SIZE=0x4000 (reduced from 0x8000) to mitigate OOM
- Need to test — may need multiple runs for CTX_SCAN to hit 1515

## Attempt 18: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x7c00
- Calibration passed! `SPLIT_TARGET` loaded, `READER` and `STAGE_LOCATED` fired
- **FAILS**: `Out of bounds access` — STAGE_SIZE=0x4000 too small (RESULT_OFF=0x7900 needs at least 0x7908)
- **Fix**: STAGE_SIZE=0x7c00 (fits font + all offsets: STAGE_READ_TEST=0x7800, RESULT_OFF=0x7900)
- Need to test

## Attempt 19: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x7c00
- First run: OOM during native stage (page reload)
- Second run: `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=1518|want=1517`
- **Analysis**: CTX_SCAN hits=1518, drift check expects early_dash_index + 4 = want → want=1517 means early_dash_index=1513
- **Fix**: STAGE_SIZE=0x6000 (compromise between 0x4000=OOB and 0x7c00=OOM)
- **Fix**: early_dash_index=1514 (to match CTX_SCAN hits=1518 → want=1518)
- Need to test

## Attempt 20: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x6000
- Drift: `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=1515|want=1518`
- CTX_SCAN hits=1515, need early_dash_index = 1515 - 4 = 1511 (matches Attempt 11 working)
- **Fix**: Reset early_dash_index to 1511
- **Fix**: STAGE_SIZE=0x7000 (28KB compromise between 0x6000=OOM and 0x4000=OOB)
- Need to test

## Observed Beacon Patterns

### WINNER beacon (consistent)
- `idx=40` — matches `winner_anchor=40` ✓
- `tableOff` varies: 0x33f0, 0x34e0, 0x3300
- `stringIdx`/`dashIdx` computed by table_shift: ~1515-1524 range

### Calibration path alternates
- **String path**: `STRING_SCAN hits=1` → checks `early_string_index`
- **Dash path**: `CTX_SCAN CAL_POST hits=X` → checks `early_dash_index`

### Successful first-run pattern
1. Calibration passes (`SPLIT_TARGET` emitted)
2. POC loads (`GET /document/en/ps5/src/poc/payload.js`)
3. Native stage starts but OOMs before `READER`/`LK_DEBUG`/`ROUNDTRIP_GATE`/`PIVOT_POST`

## Attempt 21: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x7a00
- Calibration passed! Native stage reached but `Out of bounds access`
- **Root cause**: STAGE_READ_TEST=0x7800 + READ_CHUNK_SIZE=0x100 = 0x7900 > STAGE_SIZE=0x7000
- **Fix**: STAGE_SIZE=0x7a00 (minimum to fit: 0x7900 rounded up)
- Previously 0x7c00 passed native stage but OOM'd — 0x7a00 may avoid OOM
- Need to test

## Attempt 22: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x7a00, FACE_CARRIER_COUNT=40
- First run: OOM during native stage (passed calibration with tableOff=0x34e0, hits=1515)
- Second run: `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=1518|want=1517` (tableOff=0x3300)
- **Fix**: Reduced FACE_CARRIER_COUNT from 45 to 40 to lower memory pressure in native stage
- **RESULT**: OOM during setup (before trigger armed) — 40 faces insufficient for calibration

## Attempt 23: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x7a00, STREAM_PAIR_COUNT=1600
- Restored FACE_CARRIER_COUNT=45 (required for calibration)
- Reduced STREAM_PAIR_COUNT from 1700 to 1600 to lower memory pressure
- **FAILS**: `INCONCLUSIVE_THENABLE_STAGE_BOUNDS` — expected ordinals changed with new STREAM_PAIR_COUNT
- **Fix**: Updated calibration/14.00.js expected values for STREAM_PAIR_COUNT=1600:
  - string: ordinal=191, page_steps=0, next_slot=191
  - dash: ordinal=190, page_steps=0, next_slot=190
- Need to test

## Attempt 24: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x7a00, STREAM_PAIR_COUNT=1700 (restored)
- Restored STREAM_PAIR_COUNT=1700 (working geometry)
- Restored calibration expected values for 1700 pairs
- Strategy: Keep running - non-deterministic heap layout sometimes allows native stage to complete without OOM
- tableOff=0x34e0 (hits=1515) passes calibration and reaches native stage; just need lucky run
- Need to test

## Attempt 25: lk_errno=0x2e00 (14.10 value), early_dash_index=1511, STAGE_SIZE=0x7a00
- Testing 14.10 lk_errno value (shared WebKit Neko.1400) — different libkernel layout may avoid OOM
- **LK_DEBUG beacon captured**: `errno_ptr=0x835b7f890|lk_errno=0x2e00|libkernel_base=0x835b7ca90|page_aligned=0|in_lib=1`
- **Correct lk_errno = 0x3890** (errno_ptr 0x835b7f890 - page_aligned_base 0x835b7c000 = 0x3890)
- Same correct value as with lk_errno=0x2e10
- **FAILS**: LK_BASE with wrong offset

## Attempt 26: lk_errno=0x3890 (correct), early_dash_index=1511, STAGE_SIZE=0x7a00
- Reverted to correct lk_errno=0x3890 (verified by two LK_DEBUG beacons)
- Native stage will pass LK_BASE but OOM before ROUNDTRIP_GATE
- Need lucky run with tableOff=0x34e0 (hits=1515) that doesn't OOM
- ~1/3 runs have tableOff=0x34e0 and pass calibration
- Need to test

## Attempt 27: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x7a00, STREAM_PAIR_COUNT=1650
- Reduced STREAM_PAIR_COUNT from 1700 to 1650 (~3% less memory)
- Keeps page_steps=1 (valid geometry): dash ordinal=290, string ordinal=291
- Updated calibration expected: dash={ordinal:290,page_steps:1,next_slot:86}, string={ordinal:291,page_steps:1,next_slot:87}
- Need to test

## Attempt 28: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x8000, FACE_CARRIER_COUNT=43, postChecks=48
- FACE_CARRIER_COUNT=43 (was 45, was 40) - slight reduction to lower memory
- STAGE_SIZE=0x8000 (restored original working size)
- postChecks=48 (reduced from 72)
- Need to test

## Attempt 29: lk_errno=0x3890, early_dash_index=1511, STAGE_SIZE=0x8000, FACE_CARRIER_COUNT=43, postChecks=48, STAGE_BIAS_CELLS=13
- STAGE_BIAS_CELLS=13 (was 11) - shifts allocation geometry to different heap region
- Updated calibration expected: string ordinal=397, dash ordinal=394
- May avoid OOM by landing in cleaner heap area
- Need to test

## Next Steps
1. Run with lk_errno=0x3890 and hope for non-OOM run
2. If OOM persists, may need STAGE_SIZE/ROP chain adjustments
---

## Current tree (STAGE_SIZE=0x20000, lk_errno=0xf890)

These entries are from the current working tree and are **not** comparable to the
earlier `lk_errno=0x3890` / `STAGE_SIZE=0x7a00` attempts above.

### Probe run 1 — 2026-11-29
- Calibration: `early_string_index=1510`, `early_dash_index=1510`, `winner_anchor=41`.
- `BOOT`: `earlyStringIdx=1510|earlyDashIdx=1510|stageBiasCells=11`, `keyNonce=0x001003b2`.
- `WINNER`: `idx=40|table=0x1001a17440|tableOff=0x3440|stringIdx=1517|dashIdx=1517`.
- `CTX_SCAN CAL_POST`: `hits=1516|baseline=1699`.
- Result: `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT|got=1516|want=1517`.

The runtime formula is `base - (winner - anchor) + table_shift`, with
`winner_delta=-1` and `table_shift=6`, so a base of `1510` expects `1517`. The
dash scan measured `1516`. Set `early_dash_index=1509` (string stays `1510`) so
the dash branch expects `1516`; the string branch still expects `1517`.

### Probe run 2 — 2026-11-29
- Calibration: `early_string_index=1510`, `early_dash_index=1509`.
- `WINNER`: `idx=40|tableOff=0x3440|stringIdx=1517|dashIdx=1516`.
- `CTX_SCAN CAL_POST`: `hits=1516` → **calibration passed**.
- `SPLIT_TARGET`, `STAGE_VALIDATE`, `PACKED_SELF_READ`, `READER`,
  `ROUNDTRIP_GATE`, `STAGE_LOCATED`, `PC_PRE pass=0/1` all fired.
- `NATIVE_RET rsp=0x7ef46a388|value=0x74`: the pre-pivot `poc_prepare()`
  native call failed its stack capture, so the run never reached pass 2. The
  probe was moved to a post-pivot design (`poc_finish()` runs each syscall as
  its own native call); `poc_prepare()` is no longer used by the probe.

### Probe run 3 — 2026-11-29
- Same calibration, new `keyNonce=0x0010091e`.
- `WINNER`: `idx=40|tableOff=0x3300|stringIdx=1517|dashIdx=1516`.
- `CTX_SCAN CAL_POST`: `hits=1518` → `DIRECT_DASH_INDEX_DRIFT|got=1518|want=1516`.
- The `table_shift` clamp was `±6`; for `tableOff=0x3300` the formula wants
  `floor((0x3850-0x3300)/0x140)*2 = 8`. Raised the clamp to `±8`, so the same
  `tableOff` now expects `dashIdx=1518` while `0x3440` still expects `1516`.

### Probe run 4 — 2026-11-29 (successful main chain)
- Calibration: `early_string_index=1510`, `early_dash_index=1509`, clamp `±8`.
- `WINNER`: `idx=40|tableOff=0x3440|dashIdx=1516`.
- `CTX_SCAN CAL_POST`: `hits=1516` → calibration passed.
- `SPLIT_TARGET`, `STAGE_VALIDATE`, `PACKED_SELF_READ`, `READER`,
  `ROUNDTRIP_GATE`, `STAGE_LOCATED`, `PC_PRE pass=0/1/2`,
  `SETTER_RETURN pass=2`, `PIVOT_POST`, `VERDICT 369` all fired. The main chain
  is healthy.
- Post-pivot `native_call()` failed with `NATIVE_RETURN_ADDRESS`
  (`rsp=0x7efba62d8|value=0x74`) for every probe, so the post-pivot probe was
  reverted. The probe now runs inside the main chain and ends with `errno()`.

### Probe run 5 — 2026-11-29 (Batch 1 data)
- `keyNonce=0x001002ac`, `VERDICT 370`.
- Calibration passed: `WINNER idx=40|tableOff=0x3440|dashIdx=1516`,
  `CTX_SCAN hits=1516`.
- Full sandbox table obtained. Key results:
  - `getuid=1`, `geteuid=1`, `is_in_sandbox=1`.
  - `mmap_anon=0x200e6c000`, `socket_inet=5`, `socketpair_unix=0` (fds 8,9).
  - `open("/dev/null")=12`, `stat("/")=0`, `randomized_path=0`
    (`"2YZvvqaP1N"`, len 11).
  - `sysctl([1,1])=0` → `"FreeBSD"`, len 8.
  - `dlsym_module_list=-1`, `dlsym_out=0`; fallback errno `3` (ESRCH) is stale.
  - `pipe(0x2a)=10`, fd pair stayed `0,0` → syscall `0x2a` is not the usable
    pipe ABI on 14.00.
- Batch 2 (`payload.probe2.js`) tests nearby pipe numbers, device paths,
  `KERN_OSRELEASE`/`KERN_VERSION`, socket fcntl/setsockopt, and puts `dlsym`
  last so the fallback errno belongs to it.

### Probe run 6 — 2026-11-29 (Batch 2 data)
- `keyNonce=0x00100756`, `VERDICT 371`, calibration passed.
- Device results: `/dev/zero=8`, `/dev/urandom=9`, `/dev/random` not yet tested;
  `/dev/bpf`, `/dev/dri/card0`, `/dev/ion`, `/dev/gpu` all `-1`.
- Socket results: `socket_inet=5`, `setsockopt(5, SOL_SOCKET, SO_REUSEADDR)=0`,
  `fcntl(5, F_GETFD)=-1` (fcntl ABI needs checking).
- Pipe candidates: `0x2b=1`, `0x2c=0`, `0x2d=-1`; none wrote an fd pair.
- Sysctl: `KERN_OSRELEASE="0.0-prototype"` (len 14),
  `KERN_VERSION=0x00030b52` (len 4).
- `dlsym_module_list=-1`, output 0. The fallback errno `3` is unreliable: the
  raw `lk_close+7` stub bypasses the libc errno-setting path.
- Batch 3 (`payload.probe3.js`) targets `KERN_PROC_*`, `HW_*`,
  `KERN_BOOTTIME`, `KERN_NPROCS`, and direct `/dev/mem` / `/dev/kmem` opens.

### Probe run 8 — 2026-11-29 (Batch 3 data)
- `keyNonce=0x00100438`, `VERDICT 373`, calibration passed. Run 7 hit a
  transient `STAGE_STOP|STRERROR_GOT`; Run 8 was clean.
- `KERN_PROC_ALL`, `KERN_PROC` app-info (subcommand 35), and `KERN_PROC_ARGS`
  all returned `-1`; the process-information sysctls are blocked.
- `KERN_BOOTTIME` works (`tv_sec=0x6b0c0f6a`, `tv_usec=0x2a16b`).
- `KERN_NPROCS` returns `0`.
- `HW_MACHINE="amd64"`, `HW_MODEL="100-000000735"`, `HW_NCPU=16`,
  `HW_PAGESIZE=0x4000` (16 KiB). `HW_PHYSMEM` returned `-1`.
- `/dev/mem` and `/dev/kmem` returned `-1`; `/dev/random` opened as fd 5.
- Fallback errno `2` (ENOENT), likely from the last failed device open.
- Batch 4 (`payload.probe4.js`) targets devfs enumeration (`getdents`),
  `jitshm_create`/`jitshm_alias`, `umtx_op`, and `mprotect`/`munmap`.

### Probe run 9 — 2026-11-29 (Batch 4 data)
- `keyNonce=0x0010012a`, `VERDICT 374`, calibration passed.
- `open("/dev")=5`, `getdents(5, 0x1000)=0x540`; the buffer shows `.`, `..`,
  `random`, `urandom`, `zero`.
- `jitshm_create` 4K/16K/RWX and `jitshm_alias` all returned `-1`; fallback
  errno `1` (`EPERM`) is consistent with the jitshm family being denied.
- `umtx_op(UMTX_OP_WAKE_PRIVATE)=0` → the futex/umtx path is reachable.
- `mmap(0x300000000, MAP_FIXED)=0x300000000`, `mprotect=0`, `munmap=0`.
- Batch 5 (`payload.probe5.js`) tests `UMTX_OP_SHM` create/lookup/alive/destroy,
  `thr_new` reachability, and `cpuset_setaffinity`. A positive SHM fd makes the
  CVE-2024-43102 race the leading Phase 2 candidate.

### Probe runs 10–19 — OOM after SPLIT_TARGET
- Calibration was correct (`calIndex=1516` or `1518`), and every run reached
  `SPLIT_TARGET`.
- The page then reloaded before `STAGE_VALIDATE` with an on-console OOM.
- The probe script is **not** involved: `boot_native_stage` (and
  `payload.probe5.js`) is not reached until after `STAGE_VALIDATE`,
  `PACKED_SELF_READ`, and `READER`. The failure is in `run_preplaced_graph`.
- Most likely cause: cumulative WebContent memory pressure after many exploit
  runs in one Guide session. Reboot the console (or fully terminate the User's
  Guide) before retrying. If OOM persists on a fresh boot, reduce
  `FACE_CARRIER_COUNT`/`STREAM_PAIR_COUNT` and recalibrate.

### OOM follow-up — POC load moved after READER
- The repeated OOMs occur after the POC script fetch and before `READER`, so
  `read_client_module()` is the likely trigger: the script fetch/evaluation
  pushes a memory-tight WebContent process over its limit at the first
  arbitrary read.
- `boot.js` now runs `read_client_module()` and emits/flushes `READER` before
  loading the POC plan. The script load still happens before the stage buffer
  setup, so the heap order relative to the stage is unchanged.
- `index.html` is back to `payload.js` for a base-chain check. A full power
  cycle (not a Guide reload) is required; repeated exploit runs leak WebContent
  memory. If `payload.js` still OOMs on a cold boot, reduce the spray
  (`FACE_CARRIER_COUNT`/`STREAM_PAIR_COUNT`) and recalibrate.

### Base-chain recovery — 2026-11-29
- After a full PS5 shutdown (not a Guide reload) and the `READER`-first POC
  load reorder, `payload.js` completed cleanly:
  `SPLIT_TARGET` → `PACKED_SELF_READ` → `READER` → `STAGE_LOCATED` →
  `PIVOT_POST result=0x50` → `VERDICT 80`, with the notification.
- The OOM was WebContent memory pressure; a cold boot plus moving the POC fetch
  out of the `read_client_module` window recovered the base chain.
- `index.html` is back on `payload.probe5.js` for the `UMTX_OP_SHM` probe.

### Process-reuse OOM — 2026-11-29
- After the cold-boot `payload.js` success (`VERDICT 80`), the next 11
  `payload.probe5.js` runs all OOM'd after `READER`/`STAGE_VALIDATE`.
- The first run after a cold boot succeeds; subsequent runs in the same
  WebContent process OOM even after a Guide reload. The exploit's font spray is
  not freed when the page reloads.
- Operational rule: **one exploit/probe run per cold boot**. Set the desired
  `POC_SCRIPT` before powering on, then run the Guide once.

### OOM follow-up 2 — smaller stage buffer
- The OOM occurs after `READER`/the POC fetch and before `STAGE_LOCATED`, so
  the 0x20000 stage font buffer is the likely peak.
- `STAGE_SIZE` reduced from `0x20000` to `0x12000` (the font itself is 1353
  bytes; `RESULT_OFF=0xc000`, `STAGE_READ_TEST=0x8000`, `HEAP_OFFSET=0x10000`
  all still fit). The arena shrinks to 8 KiB, enough for Batch 5 and the
  notification payload; Batch 3's 0x8000 `KERN_PROC_ALL` buffer would need the
  larger stage.
- Added `STAGE_FIXTURE`, `STAGE_FACE`, and `STAGE_TARGET` markers with flushes
  so the next run shows whether the failure is the buffer allocation, the font
  face add, or `locate_stage`.

### OOM follow-up 3 — fewer face carriers
- With `STAGE_SIZE=0x12000`, the markers show `STAGE_FIXTURE`,
  `STAGE_FACE added=1`, and `STAGE_TARGET added=1`; there is no
  `STAGE_CONSUMER`/`STAGE_LOCATED`.
- So the OOM is at the first arbitrary read after adding the stage face and
  target, i.e. `read_qword(winner_view, TABLE_OFFSET)`.
- Reduced `FACE_CARRIER_COUNT` from 2000 to 1000 (the UAF winner is index 40)
  and added `STAGE_CONSUMER` / `STAGE_LOCATE_ENTER` markers.
- If it still OOMs there, the 1700 canvas contexts are the dominant memory and
  the next step is a smaller `STREAM_PAIR_COUNT` with recalibration.

### OOM follow-up 4 — face count 1000 reached the consumer table
- With `FACE_CARRIER_COUNT=1000`, `STAGE_FIXTURE`, `STAGE_FACE`,
  `STAGE_TARGET`, and `STAGE_CONSUMER` all fire (e.g.
  `STAGE_CONSUMER table=0x1001c52a40|op=1|max=512`).
- No `STAGE_LOCATE_ENTER`/`STAGE_LOCATED`, so the OOM is in `locate_stage()`'s
  first arbitrary reads.
- Reduced `FACE_CARRIER_COUNT` to 500 (winner is still index 40) and added
  `LOCATE_HEADER`, `LOCATE_BUCKETS`, `LOCATE_SET`, `LOCATE_SOURCES`, and
  `LOCATE_VIEW` markers with flushes inside `locate_stage`.
- If it still OOMs at the first `LOCATE_*` marker, the 1700 canvas contexts are
  the dominant memory and the next step is a smaller `STREAM_PAIR_COUNT` with
  recalibration.

### OOM follow-up 5 — 500 faces reach LOCATE_VIEW
- With `FACE_CARRIER_COUNT=500`, all locate markers fire:
  `LOCATE_HEADER keys=1|size=8`, `LOCATE_BUCKETS size=8`,
  `LOCATE_SET set=0x10001ecee0|face=0x100193a400`,
  `LOCATE_SOURCES sources=0x10001fff20|size=1`,
  `LOCATE_VIEW len=0x12000|backing=0x1000369000`.
- No `STAGE_LOCATED`: the remaining failure is the separate
  `read_memory(stage_backing + 0x300, 16, 'STAGE_SIGNATURE')`.
- Removed the diagnostic `STAGE_*`/`LOCATE_*` beacons and flushes (they added
  memory/network pressure), and replaced the native signature read with the JS
  `stage_raw` copy. The view length/backing check and the following
  `STAGE_ALIAS` read still validate the native mapping.
- The 500-face build reached this point without a cold boot; with the extra
  read and diagnostics removed, it should cross `STAGE_LOCATED`.

### OOM follow-up 6 — 100 face carriers
- The 500-face build reached `LOCATE_VIEW`; after removing the extra signature
  read and diagnostics, runs reach `STAGE_CONSUMER` but not `STAGE_LOCATED`.
- `STAGE_LOCATED` was buffered before the `STAGE_ALIAS` read, so the missing
  marker does not prove `locate_stage()` failed; the alias read is the likely
  new limit.
- Reduced `FACE_CARRIER_COUNT` to 100 (winner is still index 40) and added a
  flush after `STAGE_LOCATED` so the next run distinguishes
  `locate_stage` failure from the alias read.

### OOM follow-up 7 — release unused carriers
- With `FACE_CARRIER_COUNT=100`, `STAGE_LOCATED` now fires
  (`backing=0x1000369000`), so `locate_stage()` succeeds and the alias/resolve
  reads are the next limit.
- Before `run_preplaced_graph`, the 1698 unused canvas contexts, the unused
  carrier views, and the unused spray strings are released (`MEM_RELEASE`
  beacon). Only `winner_view`, `carrier_contexts[idx+4..5]`, and
  `spray_strings[idx+5]` remain.
- This should free the dominant WebContent memory before the stage buffer and
  the remaining arbitrary reads.

### OOM follow-up 8 — reduce stream pairs to 1600
- With `FACE_CARRIER_COUNT=100` and the unused-carrier release, `STAGE_LOCATED`
  fires reliably, but the alias/`resolve_kernel` reads still OOM.
- The 1600 canvas contexts remain the dominant memory. Reduced
  `STREAM_PAIR_COUNT` from 1700 to 1600; the victim index is ~1516, so
  1516+5 < 1600 still holds.
- This changes `make_phase_plan`'s ordinal/alloc_base, so watch `WINNER` /
  `CTX_SCAN` for index drift. If the measured dash index shifts, adjust
  `early_dash_index` from the log.

### 1600-pair calibration — OOM gone, dash index shifted
- `STREAM_PAIR_COUNT=1600` eliminated the OOM: runs reached
  `INCONCLUSIVE_DIRECT_DASH_INDEX_DRIFT` instead of reloading.
- `WINNER idx=40|tableOff=0x3760|stringIdx=1511|dashIdx=1510`;
  `CTX_SCAN CAL_POST hits=1411`.
- The 100-pair reduction shifts the measured dash index by -99:
  `got=1411|want=1510`. Updated the bases by -99:
  `early_string_index=1411`, `early_dash_index=1410`, so the runtime
  string/dash expectations become 1412/1411.

### 1500-pair build + alias skip
- 1600 pairs eliminated the reload OOM but left the alias/resolve reads
  memory-tight; the ±1 dash drift also caused intermittent calibration
  failures (`got=1412|want=1413`).
- Reduced `STREAM_PAIR_COUNT` to 1500; the expected dash index shifts by about
  -100, so calibration bases are now `1311/1310`.
- Skipped the native `STAGE_ALIAS` arbitrary read (use the shared JS nonce).
  The native view length/backing check and the guarded `STAGE_READ_TEST` still
  validate sharing.
- Remaining risk: the ±1 `table_shift` drift can still fail some runs; retry
  until `SPLIT_TARGET` passes. If `resolve_kernel` still OOMs, the next lever is
  releasing/GC-ing the 1500 canvas contexts more aggressively.

### 1500 pairs -> THENABLE_STAGE_BOUNDS
- `STREAM_PAIR_COUNT=1500` fails in the thenable with
  `INCONCLUSIVE_THENABLE_STAGE_BOUNDS`: the pre-placed stage strings no longer
  fit inside the chunk for the current `page0`/chunk geometry.
- Reverted to `STREAM_PAIR_COUNT=1600` with `early_string_index=1411`,
  `early_dash_index=1410`, and kept the skipped native alias read.
- 1600 is the smallest pair count that passes the thenable bounds. The
  `table_shift` formula still has a +-1 drift for some `tableOff` values, so
  retry until `SPLIT_TARGET` passes; the passing runs now skip the alias read
  and should reach `PC_PRE`.

### 1600 pairs + alias skip — GC attempt
- The 1600 build passes the thenable bounds. Passing-calibration runs reach
  `STAGE_LOCATED`, but still reload before `PC_PRE`; the remaining reads
  (`STAGE_READ_TEST`, `resolve_kernel`) hit the memory limit with the 1600
  canvas contexts still live.
- Added a guarded `collect_garbage()` helper (`gc()` when WebKit exposes it)
  after the carrier release and again after `STAGE_LOCATED`, before the stage
  read test / `resolve_kernel`.
- The ±1 `table_shift` drift still fails some runs
  (`got=1412|want=1413`); retry until `SPLIT_TARGET` passes.

### Preload the POC plan before the spray
- Passing 1600-pair runs reach `STAGE_LOCATED` but reload before `PC_PRE`;
  the remaining reads are `STAGE_READ_TEST`/`resolve_kernel`.
- The probe plan is now loaded in `main.js` before `arw_main()` (and before the
  font/canvas spray). `boot_native_stage()` only falls back to loading it if
  `poc_run` is missing. This moves the script compilation out of the
  memory-tight `READER` -> `resolve_kernel` window.
- The early allocation may shift the spray layout by a few slots; watch
  `WINNER`/`CTX_SCAN` and adjust `early_string_index`/`early_dash_index` if the
  measured index shifts.

### Preload shifted the string index by -9
- The POC preload removed the OOM (runs return clean verdicts instead of
  reloading), but it shifted the measured string index to `1409`.
- With bases `1411/1410` the runtime wanted `1418`:
  `INCONCLUSIVE_CAL_INDEX_DRIFT|got=1409|want=1418`.
- Adjusted the bases by -9 to `1402/1401`; the runtime expectation becomes
  ~1409. Watch the next `WINNER`/`CTX_SCAN` for residual ±1 drift.

### OffscreenCanvas carriers
- The 1600 DOM canvas elements are the dominant WebContent memory. `init_fontface`
  now uses `new OffscreenCanvas(0,0).getContext('2d')` when available, falling
  back to a DOM canvas. A `CARRIER_KIND` beacon records which path was used.
- This should cut the per-carrier memory substantially and leave room for the
  post-`STAGE_LOCATED` reads. It may shift the spray layout; watch
  `CARRIER_KIND`/`WINNER`/`CTX_SCAN` and adjust the calibration base.

### Back to the winning spray + preloaded POC
- `CARRIER_KIND dom` showed OffscreenCanvas is unavailable, so the reduced
  spray only moved the calibration without fixing memory.
- Restored the winning 2000-face / 1700-pair / 0x20000-stage configuration and
  the 1510/1509 bases. Restored the native alias read and removed the
  probe-specific carrier release/consumer diagnostics.
- Kept the one real fix: `main.js` preloads the POC plan before `arw_main()`,
  so the probe script compilation no longer happens inside the native stage.
  The base `payload.js` chain already proved this configuration works on a
  fresh process; the probe adds only main-chain syscalls, not extra stage reads.

### Minimal probe plan, no preload
- The POC preload shifted the spray layout and broke calibration
  (`want` drifted through 1512-1525). The reduced spray counts did the same.
- Restored the exact winning configuration: 2000 faces, 1700 pairs,
  `STAGE_SIZE=0x20000`, bases `1510/1509`, native alias read, no carrier
  release, no POC preload.
- Rewrote `payload.probe5.js` as one minimal `poc_run` (no helper functions,
  no output buffers, 8 syscalls + errno). The script compilation inside the
  native stage is now close to `payload.js` size, so the heap layout stays the
  proven one while the last-minute allocation is much smaller.

### Anchor matches the restored winner (31)
- The restored 2000/1700 config now reports `WINNER idx=31|tableOff=0x33f0`.
  With `winner_anchor=41` the formula added +10 and expected 1525/1526 while
  the measured index stayed 1516/1517.
- Set `winner_anchor=31`, `early_string_index=1511`, `early_dash_index=1510`.
  With table shift 6 this expects string 1517 / dash 1516, matching the
  measured values.

### Load the POC plan after resolve_kernel
- Passing-calibration runs reach `STAGE_LOCATED` but OOM during
  `resolve_kernel`; the probe plan's compiled functions were live during those
  arbitrary reads.
- Moved `load_script()` to after `native_context` is set, immediately before the
  three capture/pivot passes. The stage reads and `resolve_kernel` now run
  without the plan's memory; the plan is compiled only when the pass loop is
  about to use it.
- If the compilation itself OOMs, `STAGE_LOCATED`/`ROUNDTRIP_GATE` will still
  appear, so the next log pinpoints the remaining boundary.

### Remove the stage-flush allocation
- The known-good `payload.js` chain did not flush `READER`/`STAGE_LOCATED`;
  those beacons stayed buffered. Our diagnostic flush after `STAGE_LOCATED`
  calls `sendBeacon`, allocating network buffers immediately before
  `STAGE_ALIAS`/`READ_CHUNK`/`resolve_kernel` — the exact OOM point.
- Removed the `READER`/`STAGE_LOCATED` flushes and the `CARRIER_KIND` beacon,
  restoring the base-chain beacon behavior. The beacons are still recorded and
  sent with the next natural flush.

### Single-call UMTX_OP_SHM probe
- The 8-call probe still dies after `STAGE_LOCATED`; the known-good
  `payload.js` chain is a single call and completes the same stage reads on a
  fresh process.
- `payload.probe6.js` now does exactly one syscall:
  `_umtx_op(0, UMTX_OP_SHM=16, UMTX_SHM_CREAT=1, key, 0)`.
  A positive return is a new shm fd; `-1` means the sandbox denied the SHM path.
- The thenable still has heap-dependent `THENABLE_STAGE_BOUNDS` and
  `CAL_TARGET_CHUNK_BOUNDARY` failures; retry until `SPLIT_TARGET` passes.
- `index.html` now selects `payload.probe6.js`.

### Revert the OffscreenCanvas heap experiment
- `CARRIER_KIND dom` showed OffscreenCanvas was never usable, but the
  `new OffscreenCanvas(0,0)`/exception path still ran for all 1700 carriers and
  shifted the winner from 40 to 31, increasing `THENABLE_STAGE_BOUNDS`.
- Restored the original `document.createElement('canvas')` code and the exact
  winning calibration (`1510/1509`, `winner_anchor=41`).
- `payload.probe6.js` remains the single `_umtx_op(UMTX_OP_SHM,
  UMTX_SHM_CREAT, key, 0)` call, so the chain is the same shape as the working
  notification payload.

### One-call probe ran: UMTX_OP_SHM is op 25
- Run 220 completed the full chain: `PIVOT_POST`, `VERDICT 111`, and
  `POC_RESULT idx=1|tag=umtx_shm_creat|rax=454|ret=0x0`.
- The return 0 was **not** a SHM fd: op 16 is `UMTX_OP_WAKE_PRIVATE`, not
  `UMTX_OP_SHM`. The FreeBSD 11+ table puts `UMTX_OP_SHM` at **25**
  (`... WAKE_PRIVATE=16, MUTEX_WAIT=17, MUTEX_WAKE=18, SEM_WAIT=19,
  SEM_WAKE=20, NWAKE_PRIVATE=21, MUTEX_WAKE2=22, SEM2_WAIT=23, SEM2_WAKE=24,
  SHM=25`).
- Updated `payload.probe6.js` to `_umtx_op(0, 25, UMTX_SHM_CREAT=1, key, 0)`.
  A positive return is a real shm fd and confirms the CVE-2024-43102 path.

### Op 25 SHM create returned -1
- Run 221 (`VERDICT 112`) completed the chain; `umtx_shm_creat` with op 25
  returned `-1`.
- The return alone does not distinguish sandbox denial (EPERM/EACCES) from a
  wrong op/argument (EINVAL/EFAULT/ESRCH).
- `payload.probe6.js` now appends an `errno()` call immediately after the SHM
  create, so `POC_ERRNO` gives the exact failure reason.

### Option 1: full libkernel _umtx_op wrapper finder
- The control `open("/nonexistent")` returned `-1` with errno `0`, proving the
  raw `lk_close+7` stub bypasses the libkernel errno path. All previous errno
  values were invalid.
- `payload.probe8.js` computes the libkernel base from
  `errno_fn - OFFSETS.lk_errno`, reads the `lk_close` stub bytes, and scans a
  0x4000 window for `mov rax,454; syscall` (or `mov eax,454; syscall`).
- If found, it calls the **full wrapper entry** (which runs the carry/errno
  path) with `(0, 25, UMTX_SHM_CREAT, key, 0)` and then `errno()`.
  If not found, it falls back to the raw stub.
- Beacons: `LK_STUB` (first 32 bytes) and `STUB_SCAN found=0x...`.

### Stub scan moved to poc_finish
- Scanning 4 KiB chunks inside `poc_run` (pass 2) OOM'd before the chain.
- `payload.probe8.js` keeps the known-good one-call chain in `poc_run` and
  moves the `LK_STUB` read + 0x4000 scan into `poc_finish`, after the pivot,
  where `read_memory` is already proven by the POC_OUT path.
- `poc_finish` scans 0x400-byte chunks and logs the found RVA so the next run
  can call the full `_umtx_op` wrapper directly.

### Minimal lk_close stub reader
- The 0x4000 scan in `poc_finish` still reloaded, and the buffered `LK_STUB`
  beacon was lost with it.
- `payload.probe8.js` now reads only 32 bytes at `lk_close`, emits `LK_STUB`,
  and flushes immediately. No scan in this run.
- The next scan will be targeted once the stub encoding/stride is known.

### Option 1 implementation: ELF dynsym lookup
- Libkernel text is XOM, so reading the `lk_close` stub bytes fails even
  during the stage boot.
- Added `find_libkernel_symbol()` in `boot.js`: parses the libkernel ELF
  program headers/dynamic segment/SysV hash table and looks up `_umtx_op`
  (fallback `sceKernelUmtxOp`) in the readable data pages.
- `SYM_UMTX` logs the base/name/RVA/address. `payload.probe9.js` calls the full
  wrapper when found, then `errno()`, so `POC_ERRNO` is the real error.
- Falls back to the raw stub if the symbol is not exported.

### ELF symbol lookup OOMs in the stage boot
- `find_libkernel_symbol()` runs after `resolve_kernel`, but its ELF
  header/PHDR/dynamic/hash reads add enough arbitrary reads to OOM the
  memory-tight stage boot. No `SYM_UMTX` beacon survives.
- Libkernel text is XOM, so the stub-byte approach is impossible; the data-page
  ELF parser is the only runtime route, and it does not fit the current memory
  budget.
- The `UMTX_OP_SHM` create (-1) therefore remains unclassified. The most likely
  explanation is sandbox denial of `shm_alloc`, but `EINVAL` (op absent) cannot
  be excluded.
- Direct next step if the SHM question matters: obtain a libkernel 14.00 dump
  and read the `_umtx_op` offset offline; hardcode the wrapper and call it with
  the one-call chain. Otherwise treat `UMTX_OP_SHM` as blocked/unconfirmed and
  move Phase 2 to the confirmed surfaces.
