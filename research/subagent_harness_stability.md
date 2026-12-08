# Harness stability: THENABLE_STAGE_BOUNDS, post-round death, memory

Source-only analysis of `document/en/ps5/src/{webkit/arw.js,native/boot.js,native/rop.js,native/call.js,native/arena.js}`.
No files were modified. Line numbers are from the current tree.

## 1. `THENABLE_STAGE_BOUNDS` (arw.js 700-770)

**What the names are**

- `early_real_table` (710): the victim `m_clients` HashTable pointer, read out of the
  winning carrier's `TABLE_OFFSET` (88) field. It is the leaked native table, not a
  table of winners.
- `page0` (719): `page_base_of(early_real_table) + 0x4000` — the page *after* the page
  that holds the victim table cell. **Derived per run from the leak, not fixed.**
- `chunk` (722): `early_real_table - early_real_table % 0x100000` (1 MiB bmalloc chunk).
- `make_phase_plan` (271-310): `ordinal = (dash?1:2) + 2*(STREAM_PAIR_COUNT-idx) + STAGE_BIAS_CELLS`
  (273), `page_steps = floor(ordinal/204)`, `next_slot = ordinal%204` (274-275),
  `alloc_base = page0 - page_steps*0x4000 + next_slot*0x50` (276). `all_bases[i] =
  alloc_base + i*0x50` (286), so `all_bases[11]+80` is the predicted end of the 12
  stage-string allocations. `string_plan`/`dash_plan` are the two branch predictions.
- `s_low/d_low` (727-728): block starts in the first page of the chunk (reserved area).
- `s_high/d_high` (729-730): block ends past the end of the 1 MiB chunk.
- `s_page/d_page` (731-732): block start and end are on different 0x4000 pages.

The predicate is a **fit guard**, not a validity check on the table. A passing plan is
allowed to start in the page *before* page0: the successful run at `toff=0x36c0`
(`hardware_results.md` 1087-1092) had `allocBase=0x1001a0f980`, i.e. 0x680 below
`page0=0x1001a10000`, and ended 0x2c0 below it. What is rejected is a block that
*crosses* a page, because `make_phase_plan` models the allocator as a 204-cell page
(204*0x50 = 0x3fc0, i.e. a 0x40 pad per page) but `all_bases[]` is linear. Across a
boundary the model's addresses are off by the 0x40 pad, and (at the top of the chunk)
the block spills into the next 1 MiB chunk.

**The reported failure is simple arithmetic.** `table_shift_of` (33-36):
`0x3850-0x3c60 = -0x410`, `/-0xa0 = -6.5`, `Math.round(-6.5) = -6`.
So `early_string_index = 1504`, `early_dash_index = 1503`; ordinals 405/406;
`page_steps=1`, `next_slot=201/202`; `alloc_base = page0-0x130 / page0-0xe0`;
`last = page0+0x290 / page0+0x2e0`. Start page != end page ⇒ `s_page,d_page`.
With the quoted numbers `chunk` is `0x1001b00000`, so `s_high/d_high` are also true
(`0x1001c00290 > 0x1001c00000`); the "bad=s_page,d_page only" variant was assembled
from a different plan/chunk — worth re-checking in the beacon.

**Can a different page0 fix it?** No. `page0` only translates the whole block; the
crossing is decided by `ordinal % 204`. `slot+11 > 203` is exactly the condition the
offline test already enforces (`tools/test_calibration_model.js`, page-fit guard), and
all 17 confirmed table offsets satisfy it. `toff=0x3c60` is therefore a new,
out-of-model reclaim site (like the two documented outliers), not a bad `page0`.

**Minimal change that can pass the check**
(a) Safest: treat `slot+11>203` as "re-roll", not "continue": refuse the winner and
reload/re-spray (the table site is a heap lottery; a reload usually moves it).
(b) If you want to attempt it, bias the plan one page down only when it crosses:
after 720-721, if `string_plan.next_slot + 11 > 203` rebuild with `page0 - PAGE_SIZE`
(equivalently `idx - 102`, the same page-step bias `placement_offset` uses at 20-25).
The 72-marker check in `run_preplaced_graph` (1380-1405) then either confirms the new
addresses or fails safely as `STAGE_ADDRESS_VALIDATION` — never silently.
(c) Correct long-term model: make `all_bases/bases/payloads` page-aware
(`+0x40*floor((slot+i)/204)`) and keep `s_high/s_low` as the chunk guard. Do not do
this without hardware confirmation that the strings really continue into page0.

## 2. Per-round re-capture and post-round death

- `arm_capture` (boot.js 497-503): rewrites the 192-byte fake graph into the carrier,
  sets `STAGE_K = targets.ap`, stores `0xffffffffffffffff` at `mark`, points
  `STAGE_K+8` at `stage.backing+mark`, and `STAGE_K+16` at `capture_target`.
- `read_capture` (504-517): emits a **synchronous** beacon, flushes, then restores the
  carrier and reads the captured rsp. The two pre-passes (519-531) establish `c1`;
  round 0 reuses it; rounds >0 re-capture and require `captured === c1` (556-563).
- The pivot chain (rop.js `build_call_sequence`) ends with `pop_rsp; c1` (96-98), i.e.
  it resumes the JIT frame whose return slot was captured before round 0.
- `disarm_stage` (424-429) sets `STAGE_K+8=0`, `STAGE_K+16=targets.ret`. `call.js`
  calls it in `finally` (97-104), but **the boot.js round loop never does**. After a
  round the fake observer is still armed with the pivot gadget/capture target.

That is the most likely cause of "dies after the round, before poc_done":

1. `target.sizeAdjust = next_size_adjust()` (597) queues font work.
2. Control returns; `beacon('SETTER_RETURN')` + `flush_beacons()` run **before**
   `restore_carrier` (598-601). `POC_RESULT` is a `SYNC_BEACON_TAGS` entry
   (arw.js 1598-1601), so `flush_beacons` does a *synchronous XHR* (1734-1740).
3. The sync XHR spins the run loop; WebKit services the pending sizeAdjust/font load;
   the still-armed fake observer re-enters `STAGE_K+16` = the pivot gadget with a
   consumed ROP chain → renderer death. `poc_done`/`POC_DONE` (677-686) never runs.
   `read_capture` (505-506) has the milder version of the same ordering: its
   `SETTER_RETURN` is an async `sendBeacon`, but it still runs while the capture
   target is armed and before the carrier is restored.

A bmalloc allocation/move is a *secondary* suspect, not the primary one: probe503's
`enc=0x1001bb4b40` is in the same 0x1001b chunk as the table and the predicted stage
strings, so a 0x240 malloc can land next to (or in freed cells of) the fake graph and
the 12-cell block. But a single `malloc(0x240)` that returns successfully cannot by
itself explain death between `POC_RESULT` and `POC_DONE`; the armed-observer + sync
XHR window does. Still, allocating module memory in the same chunk as the graph is
unnecessary risk.

Also note `pin_fake_object` (arw.js 1855-1866) is **defined but never called**; the
comment says it exists precisely to keep bmalloc from reusing the 0xC0 carrier under
the POC load. The fake `target` is in `stage_set`, but the extra native Ref is absent.

## 3. "There is not enough free system memory"

That string is the page-reload/WebContent-OOM banner, i.e. the renderer was killed,
not a JS exception. Pressure sources, in order:

- **1700 canvas + 2D contexts** (`init_fontface`, 612-633). This is the mass; the
  repo already recorded this (`hardware_results.md` 395-400: "the 1700 2D pair
  contexts are the mass").
- 2000×192-byte carrier buffers (`FACE_CARRIER_COUNT=2000`) = 384 KiB — negligible.
- 1700×60-char strings — negligible; `snapshot_strings` (563-568) builds a
  102,000-element array but `pre_strings.snap.length=0` (1131) frees it.
- Per round: `calls` array, beacon strings (capped at 128, arw.js 105/1586), one sync
  XHR per `POC_RESULT`/`POC_DONE`, `poc_screen` DOM growth (boot.js 21-26), and
  `read_memory` decode strings for `POC_OUT`.

Reducing `FACE_CARRIER_COUNT` saves nothing and lowers the reclaim probability.
Reducing `STREAM_PAIR_COUNT` frees the real memory but invalidates the placement
model (the 1200-pair experiment needed `placement_offset` and still failed markers,
`hardware_results.md` 460-486). **Skip the re-capture** (see 4b): it removes one
trigger + one sync XHR per round, not much memory but one whole re-entry window.

Safe, effective memory change: after the plan exists and before the POC load, drop
everything except what `run_preplaced_graph` uses — `carrier_contexts[idx+4]` and
`[idx+5]` (1308-1309), `winner_view`, `spray_strings[idx+5]` (1368/1505) — null the
other ~1698 contexts and call `collect_garbage()` (boot.js 28-33, currently unused).
The canvases are not in the DOM, so they can go. This releases the mass *before* the
rounds instead of after the OOM.

## 4. Smallest low-risk changes

**(a) Stage bounds** — arw.js 720-732: add the page-fit bias/refusal from 1(b). Keep
the `s_low/s_high` chunk guard; they are doing real work at `toff>=0x3c00`.

**(b) Post-round death** — boot.js, three one-liners plus one ordering fix:
1. After `target.sizeAdjust = next_size_adjust();` (597) call `disarm_stage()`
   immediately, before the beacon/flush. Same after the round-0 capture trigger
   (560) and in `read_capture` before the sync beacon.
2. In `read_capture` swap 505-508: `restore_carrier` + `carrier_matches` first, then
   beacon/flush. Same in the pivot path: restore (600) before 598-599.
3. Do not use sync XHR for `POC_RESULT`/`POC_DONE` after a pivot. Either remove them
   from `SYNC_BEACON_TAGS` (arw.js 1598) or buffer and flush once after `poc_finish`.
   Keep `VERDICT`/`STACK_CAPTURED` sync.
4. Optional: gate the round>0 re-capture behind `globalThis.POC_RECAPTURE !== false`;
   the JS stack depth is identical every round, so `c1` stays valid, and the guard
   `captured !== c1` becomes a no-op. Keep `pre0/pre1`.

**(c) One-round probe with an encoder** — two ways, both possible today:
- Arena encoder in `poc_prepare`: `enc = malloc(0x240)` (this is stage+0x10000,
  deterministic; arena.js 1-21). Then a single `poc_run()` round emits
  `0x710dc0(enc,...)`, appenders, and the send. Probe510 already zeroed/wrote an
  arena encoder, ran 0x710dc0 and the send from it (P510B send=1), so "JS malloc corrupts the stage"
  is not supported by the code: 0x10000..0x10240 does not overlap the capture
  (0x280), fake graph (0xb0), ROP (0x4000), or result (0xc000) regions. Probe513's
  death was the bounds abort, before any ROP.
- If the encoder must be bmalloc, hand-assemble a `call.raw` chain in the payload:
  pop rdi=0x240, ..., `0x325e70`, then `native_context.targets.mov_rdi_rax`,
  pop rsi/rdx/..., then `0x710dc0`, appenders, send. `build_call_sequence` already
  emits `raw` words verbatim (rop.js 47-53), and `mov_rdi_rax` is resolved in
  boot.js (resolve_kernel). This chains malloc→ctor in **one** round with no
  second capture.

## 5. Persistence, calibration constants, re-warm

- `earlyStringIdx=1510`, `earlyDashIdx=1509`, `stageBiasCells=11` live in
  `src/firmware/calibration/14.00.js` and are constants; nothing is learned or stored
  at runtime (no localStorage/IndexedDB anywhere in `src/`). They cannot drift, but
  if wrong they are wrong every boot.
- `toff` (and thus `0x3c60`) is the per-WebContent-process bmalloc lottery. Reloads
  reuse the same WebProcess and its high-water heap, so the same 0x1001b chunk and
  the same table offset come back. A *real* full shutdown should reset it; if 0x3c60
  survives power-cycling, either the console was resumed from rest mode (browser and
  WebContent preserved) or that is simply the deterministic first-boot geometry.
  Check: confirm a new WebContent PID each attempt.
- Other persistence: HTTP cache (`main.js` CACHE_TAG; POC uses `Date.now()` busting,
  boot.js 461-477) and BFCache. Close the browser / navigate to about:blank, or
  restart the WebContent process, between attempts.
- The exploit leaks its state into the shared process: the 1700 canvases, 2000
  carriers, the 128 KiB stage buffer, and the still-armed fake observer (see 2).
  A failed run therefore degrades the next one. Re-warm procedure: one throwaway
  page load to force a fresh WebContent, then close/reopen the browser before the
  real run; or add the cleanup from 3 + `disarm_stage()` at the end of boot.js
  (after `poc_finish`, 733-741) so a run leaves nothing armed.
