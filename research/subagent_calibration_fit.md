# Calibration fit after the per-cell / relaxed-page change

Source: `document/en/ps5/src/webkit/arw.js` (current tree). No source modified.

## 0. The invariant the model encodes

The victim table pointer is 0x10 into a 0x50 cell, so its cell index in its page is
`c = (toff - 0x10)/0x50`. For all 17 confirmed points in
`tools/test_calibration_model.js`, the calibrated branch satisfies

```
plan.ordinal % 204 == c + 9          ("K = 9")
branch = (c & 1) ? 'dash' : 'string'
```

`table_shift_of` is the closed-form inverse. Substituting `toff = 0x10 + 0x50*c`:

```
shift = round((0x3850 - toff)/0xa0) = round((180 - c)/2)
EARLY_* + shift -> ordinal -> slot = c + 9
```

Examples: c=174 (0x3670) -> shift 3 -> string 1513 -> ordinal 387 -> slot 183 = 174+9.
c=181 (0x38a0) -> shift 0 -> dash 1509 -> slot 190. c=183 (0x3940) -> shift -1 ->
dash 1508 -> slot 192. K=9 is the cell distance from the table cell to the first
pre-placed stage string.

## 1. The four observed offsets

| toff | c | branch | shift | carrier idx | ordinal | slot | c+9 |
|---|---:|---|---:|---:|---:|---:|---|
| 0x3670 | 174 | string | 3 | 1513 | 387 | 183 | 183 |
| 0x37b0 | 178 | string | 1 | 1511 | 391 | 187 | 187 (predicted) |
| 0x3bc0 | 191 | dash | -5 | 1504 | 404 | 200 | 200 |
| 0x3c60 | 193 | dash | -6 | 1503 | 406 | 202 | 202 |

Three of four are **correct index predictions**. The two high offsets cross the
204-cell boundary (200+11=211, 202+11=213), which is the page-wrap case. The
numbers reproduce the earlier beacons exactly (0x3c60 slots 201/202 string/dash,
0x3bc0 199/200).

### The per-cell function wraps the wrong way

Current (arw.js ~277):

```
cell_addr(o) = page0 - floor(o/204)*PAGE_SIZE + (o%204)*80
```

Ordinal 204 is slot 0 of the table page (`page0-0x4000`); ordinal 408 is slot 0
of the page *after* it, i.e. **page0**, not `page0-0x8000`:

```
o=407 -> page0-0x90     correct (last cell, table page)
o=408 -> page0-0x8000   WRONG (next cell is page0+0)
o=612 -> page0-0xc000   WRONG (next page is page0+0x4000)
```

Correct grid (0x40 pad at the end of each page):

```
cell_addr(o) = page0 - 2*PAGE_SIZE + floor(o/204)*PAGE_SIZE + (o%204)*80
```

For `page_steps=1` this is byte-for-byte the old `page0 - PAGE_SIZE + slot*80`, so
0x3670 is unchanged; for `page_steps=2` it is `page0 + slot*80`. The pad is
implicit: `0x50*204 = 0x3fc0`, so the jump from `page0-0x90` to `page0+0` is 0x90.

## 2. toff = 0x37b0: the required base

Failed plan (string, idx 1511), `page0 = 0x1001a10000`:

```
ordinal 391; slot 187; alloc_base = page0-0x4000+187*0x50 = 0x1001a0fa70
want = all_bases[0]+20+40 = alloc_base+60 = 0x1001a0faac
want-60 = 0x1001a0fa70 == alloc_base
```

`want` is the *expected* (wrong) address, so the plan is internally consistent and
would pass only if the strings were there. The fallback found the real block at
`g=1509`:

```
ordinal 395; slot 191; alloc_base = page0-0x4000+191*0x50 = 0x1001a0fbb0
actual marker = 0x1001a0fbec
```

Required base = actual marker - 60 = **0x1001a0fbb0**; the plan is short by
**0x140 = 4 cells = 2 index units** (ordinal 395 vs 391). This site has **K=13**:
four extra 0x50 cells were allocated between the table and the stage strings. That
is a heap-state displacement (same class as the documented outliers `0x1e10->1551`,
`0x2130->1513`), not a global formula term. Note a 0x140 step in *toff* already
moves the index by 2 (0x140/0xa0 = 2); the extra -2 is the site offset.

## 3. Minimal data-driven fix

1. **Fix the wrap direction** in `make_phase_plan`: use the corrected `cell_addr`
   above for `alloc_base`, `graph_base`, `bases`, `payloads`, `all_bases`
   (`alloc_base = cell_addr(ordinal)`). This covers 0x3bc0/0x3c60 and leaves
   0x3670 byte-identical.
2. **Make the chunk guard page-relative.** For 0x3bc0/0x3c60 `page0` is the first
   page of the next 1 MiB chunk (`page0 = chunk+CHUNK_SIZE`), so the correct block
   always sets `s_high`. Use `s_high = last > page0 + PAGE_SIZE` (a 12-cell block
   spans at most two pages) and `s_low = alloc_base < chunk`; the 72-marker check,
   which runs before any ROP write, remains the arbiter.
3. **Add a per-site plan-index bias**, default 0, applied to the *plan* index only
   (`early_string_index` also selects the carrier contexts, so do not change it):

   ```
   const PLAN_INDEX_BIAS = { 0x37b0: -2 };          // measured K=13
   const bias = PLAN_INDEX_BIAS[table_offset] || 0;
   make_phase_plan('string', page0,
       early_string_index - placement_offset(early_string_index,'string') + bias);
   make_phase_plan('dash', page0,
       early_dash_index - placement_offset(early_dash_index,'dash') + bias);
   ```

   Since `make_phase_plan` stores `cal_index = idx`, `cal_derive_phase` must compare
   to the same biased value:
   `planIdx = idx - placement_offset(idx,branch) + (PLAN_INDEX_BIAS[early_real_table & 0x3fff] || 0);`
   Keep `run_preplaced_graph(phase.idx, plan)` on the unbiased carrier idx for
   `carrier_contexts[idx+4]/[idx+5]`; pass the plan index separately.
4. **Safer fallback.** If the 12 markers fail and the +/-6 scan finds exactly one
   `g`, re-plan at that `g` and continue (the strings are physically there); if
   none or more than one, abort with `INCONCLUSIVE_...` before any write. This
   avoids tabulating every future K and reuses the 24 range checks already done.

## 4. One run of beacons to remove the remaining guesses

From the `THENABLE_BOUNDS`/`STAGE_ADDRESS_VALIDATION` site log:

- `toff`, `cell=(toff-0x10)/0x50`, `cell&3`, `toff&0x40`, `page_in_chunk=toff>>14`,
  `branch`, `shift`, `carrierIdx`, `planIdx`, `planBias`.
- `page0`, `chunk`, `page0-chunk`, `page_steps`, `next_slot`, `alloc_base`,
  `all_bases[0]`, `[2]`, `[3]`, `[11]`, `want`, `want-60`.
- On marker failure: `mi`, a 12-bit ok mask (a wrap error shows as mi=0 pass,
  mi=3.. fail; an index error as mi=0 fail), `read32(want)`, and the fallback's
  `g`, `alloc(g)`, `delta_cells=(alloc(g)-alloc_base)/0x50`.
- Victim table header `read_memory(victim_table-16,16)`: `key_count` (off 4) and
  `table_size` (off 12). This is the best structural candidate for K: if the four
  extra cells at 0x37b0 correlate with a larger `table_size`, replace the table
  with `K = f(table_size)` (e.g. `K = 5 + 2*table_size` fits K=9 at size 2 and
  K=13 at size 4 — test it). Also log `WINNER_SCAN n` / `winner`.

Run one crossing case (0x3bc0) and one non-crossing case with the corrected
`cell_addr`; the ok mask alone separates "index wrong" from "wrap wrong".

## Bottom line

- 0x3670: K=9, page_steps=1; already correct, unchanged.
- 0x3bc0/0x3c60: index predictions correct; need the upward page wrap
  (`page0+(k-2)*PAGE`) and a page-relative high bound, not new indices.
- 0x37b0: real +4-cell (K=13) site offset; required base 0x1001a0fbb0 = plan+0x140,
  so use a -2 plan-index bias and log `table_size`/`key_count` to see whether K is
  structural.
