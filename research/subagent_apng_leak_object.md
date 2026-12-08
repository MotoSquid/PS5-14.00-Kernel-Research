# APNG RGB leak: identifying the leaked object

Follow-up to `research/subagent_apng_oob.md`. Static only; no hardware, no
commits, no changes to the APNG report or any exploit file.

Input: the 192-byte RGB leak from runs 1522/1523 (exact `full=` hex in
`host.log`). The first 128 bytes are identical across both runs; the
last 64 bytes contain the ASLR-shifted pointers.

---

## 0. Short verdict

The leaked structure is **not a WebKit module vtable and does not give the
WebKit module base**.

The layout is a near-exact match for a **JavaScriptCore
`ExecutableBase`-derived cell** (most likely a stale/freed
`ExecutableBase` or `NativeExecutable` cell):

| leak offset | value (run 1522) | field |
|---|---|---|
| `0x78` | `0x0080000000000047` | nuked JSCell header (`StructureID 0x47`, nuked bit set, `CellType`) |
| `0x80` | `0x0000000880b27820` | `m_jitCodeForCall` (`RefPtr<JITCode>`) |
| `0x88` | `0x0000000880b27820` | `m_jitCodeForConstruct` (same `JITCode`) |
| `0x90` | `0x0000000806972398` | `m_jitCodeForCallWithArityCheck` |
| `0x98` | `0x000000080689bcf0` | `m_jitCodeForConstructWithArityCheck` |

The two `0x90`/`0x98` values are **JIT code entry points**, not module
text. Their stable delta `0xD66A8` is the call/construct entry-point
offset inside the JIT code block. The `0x80`/`0x88` value is the
`JITCode` object they belong to (both call and construct share it).

Evidence that this is not a module vtable/MethodTable:

- The module's `DT_RELA` table (`RVA 0x3457080`, file `0x3433080`,
  `0x50aba0` bytes, 220,284 entries, 218,349 `R_X86_64_RELATIVE`) has
  **no** adjacent relocated pointer pair with delta `0xD66A8`.
- A raw 8-byte scan of every data segment for adjacent values with delta
  `0xD66A8` also returns **zero** hits.
- The `0x80` region and the `0x90` region shift by different ASLR deltas
  (`-0xA2C000` vs `+0x2A3B8000`), so they are different mappings
  (JSC heap vs JIT executable memory), not two parts of one module.
- `ExecutableBase`'s four fields are exactly at `+0x08/+0x10/+0x18/+0x20`
  after the JSCell header (`Source/JavaScriptCore/runtime/ExecutableBase.h`
  lines 240–243), matching the leak byte-for-byte.

The leaked cell is **freed/nuked**: the `0x78` header's StructureID `0x47`
has the nuked bit set (`StructureID::nukedStructureIDBit = 1`), and the
cell at `0x38` of the same type is fully `0xaf`-poisoned. The payload at
`0x80`–`0x9f` is stale data from before the nuke.

**Addrof consequence:** this is a stale JSC heap/JIT pointer leak and a
heap-grooming oracle, not a direct addrof of a live JS object and not a
WebKit module-base leak. The next static check is in §8.

---

## 1. The exact 192-byte leak (decoded)

From `host.log` (run 1522):

```
00  ff000000000000000000000000000000  00000000000000ff 0000000000000000
10  01000000000000000000000000040600  0000000000000001 0006040000000000
20  0051000008000000afafafafafafaffc  0000000800005100 fcafafafafafafaf
30  00000000000000004700000000008000  0000000000000000 0080000000000047
40  00602b0000af4f009fefdc9500af4f00  004faf00002b6000 004faf0095dcef9f
50  00af4f0000af4f0000a35a000055e191  004faf00004faf00 91e15500005aa300
60  afafafafafafafafafafafafafafaff0  afafafafafafafaf f0afafafafafafaf
70  00000000000000004700000000008000  0000000000000000 0080000000000047
80  2078b280080000002078b28008000000  0000000880b27820 0000000880b27820
90  9823970608000000f0bc890608000000  0000000806972398 000000080689bcf0
a0  01000000ac000000afafafafafafaff8  000000ac00000001 f8afafafafafafaf
b0  00000000000000002100000000000000  0000000000000000 0000000000000021
```

Run 1523 differs only at `0x80`, `0x88`, `0x90`, `0x98`:

| offset | run 1522 | run 1523 | delta |
|---|---|---|---|
| `0x80` | `0x0000000880b27820` | `0x00000008800fb820` | `-0xA2C000` |
| `0x88` | `0x0000000880b27820` | `0x00000008800fb820` | `-0xA2C000` |
| `0x90` | `0x0000000806972398` | `0x0000000830d2a398` | `+0x2A3B8000` |
| `0x98` | `0x000000080689bcf0` | `0x0000000830c53cf0` | `+0x2A3B8000` |

`0x90`−`0x98` = `0xD66A8` in both runs. The two `0x80`/`0x88` values are
identical within a run.

The `0xaf` runs are the JSC/bmalloc free-list poison. The `0x38` object is
the same type as the `0x78` object and is fully poisoned; the `0x78`
object retains its pre-free payload.

---

## 2. Candidate table

| # | Candidate | Evidence for | Evidence against | Verdict |
|---|---|---|---|---|
| 1 | `JSC::ExecutableBase` / `NativeExecutable` cell (freed/nuked) | Four fields match `ExecutableBase` exactly: `+0x08 m_jitCodeForCall`, `+0x10 m_jitCodeForConstruct` (same object), `+0x18`/`+0x20` arity-check entry points; `0x90`−`0x98` = `0xD66A8`; `Executable` ClassInfo exists at RVA `0x326ea10`, size `0x28`; nuked JSCell header at `0x78` | Header `m_type=0` (`CellType`) matches the `Executable` base structure, not `NativeExecutableType` (`0x08`); the cell size/class (0x28/0x30 vs NativeExecutable 0x50) is ambiguous; the cell is freed, so the payload is stale | **Top candidate** |
| 2 | `JSC::Structure` / `StructureRareData` | JSCell header at `0x78`; `StructureID` and `m_blob` are nearby | `Structure` uses `m_type=StructureType (1)`, not `0`; `m_blob` at `+0x08` is a 4-byte bitfield, not a 64-bit pointer; `StructureRareData` is size `0x60` and has no code-pointer fields | Unlikely |
| 3 | `JSC::ClassInfo` / `MethodTable` | `ClassInfo` contains a 24-entry `MethodTable` of code pointers | `ClassInfo` is static module data, not a heap cell with a JSCell header; no adjacent module pair with delta `0xD66A8`; `0x80`/`0x88` are heap pointers, not method entries | Unlikely |
| 4 | Native C++ vtable object (WebKit) | Two adjacent code pointers with a stable delta | Vtables live at offset 0, not `+0x18`; no module RELA/raw pair with delta `0xD66A8`; the code pair shifts with a different ASLR delta than the heap pair | Unlikely |
| 5 | `JSC::PropertyTable` / `JSScriptFetcher` / `JSFunction` | Same size class (0x28/0x30) and JSCell header | Field semantics do not match: no `RefPtr<JITCode>` pair followed by two code entry points; `JSFunction` has `m_executable`/`m_scope`, not JITCode refs | Unlikely |

The rest of this report develops candidate 1.

---

## 3. Exact layout match: `JSC::ExecutableBase`

### 3.1 Source layout

`Source/JavaScriptCore/runtime/ExecutableBase.h` (WebKit-7616.1.27.211.1),
lines 57–75 and 240–243:

```
class ExecutableBase : public JSCell {
    ...
    RefPtr<JITCode> m_jitCodeForCall;
    RefPtr<JITCode> m_jitCodeForConstruct;
    CodePtr<JSEntryPtrTag> m_jitCodeForCallWithArityCheck;
    CodePtr<JSEntryPtrTag> m_jitCodeForConstructWithArityCheck;
};
```

`ExecutableBase` is a JSCell (8-byte header) followed by four 8-byte fields,
so `sizeof(ExecutableBase)` is `0x28`. `ExecutableBase::createStructure`
uses `TypeInfo(CellType, StructureFlags)` (line 104), i.e. **`m_type = 0`**.
That is exactly the leaked header's type byte.

`Source/JavaScriptCore/runtime/NativeExecutable.h` adds
`m_function`, `m_constructor`, `m_implementationVisibility`, `m_name`,
`m_asString`, making `sizeof(NativeExecutable) = 0x50`; its
`createStructure` uses `TypeInfo(NativeExecutableType, ...)`, i.e.
**`m_type = 8`**. The leaked header's `m_type=0` therefore matches the
`ExecutableBase` base structure, not a live `NativeExecutable`.

### 3.2 ClassInfo evidence (binary)

| ClassInfo | RVA | file (+0x4000) | className string RVA | parent | static size |
|---|---:|---:|---:|---:|---:|
| `Executable` | `0x326ea10` | `0x3272a10` | `0x2f261a8` (`"Executable"`) | none | `0x28` |
| `NativeExecutable` | `0x327a400` | `0x327e400` | `0x2f485e6` (`"NativeExecutable"`) | `0x326ea10` | `0x50` |
| `Function` (JSFunction) | `0x3270370` | `0x3274370` | `0x2fa5a5c` (`"Function"`) | `0x3277138` | `0x30` |
| `Object` | `0x3277138` | `0x327b138` | `0x2fcb176` (`"Object"`) | none | `0x10` |

The `Executable` ClassInfo is at RVA `0x326ea10` (segment 3, file =
RVA + `0x4000`); its `staticClassSize` field is `0x28`, matching the
leaked four-field object. `NativeExecutable` is `0x50`, not the leaked
size.

The `Executable` ClassInfo's `MethodTable` entries are the common
`ExecutableBase` defaults (`0x18a68`, `0x15b20`, `0x15b28`, `0xb9318`,
`0x1287b8`, ...), not the leaked `0x06972398`/`0x0689bcf0` pair. That is
expected: the leaked pair is the per-object JIT entry points, not the
ClassInfo method table.

### 3.3 Field-by-field mapping

Leaked cell at `0x78` (offsets relative to the cell base):

```
+0x00  0x0080000000000047   JSCell header:
                           StructureID 0x47 (low bit 1 = NUKED),
                           indexingType 0x00, JSType 0x00 (CellType),
                           flags 0x80, cellState 0x00
+0x08  0x0000000880b27820   m_jitCodeForCall
+0x10  0x0000000880b27820   m_jitCodeForConstruct (same JITCode)
+0x18  0x0000000806972398   m_jitCodeForCallWithArityCheck
+0x20  0x000000080689bcf0   m_jitCodeForConstructWithArityCheck
+0x28  0x000000ac00000001   next cell header / subclass field (see §5)
```

The two identical `0x80`/`0x88` values are the same `JITCode` object for
call and construct. The two `0x90`/`0x98` values are the lazily cached
arity-check entry points, both inside that JITCode's generated code.

`m_jitCodeForCallWithArityCheck` and `m_jitCodeForConstructWithArityCheck`
are set by `ExecutableBase::entrypointFor(kind, MustCheckArity)` and cached
in the object (`ExecutableBase.h` lines 147–173). They are code pointers
into the JIT code, not module text.

---

## 4. Why the `0xD66A8` pair is not module code

This is the load-bearing negative result.

### 4.1 RELA search

The module has a standard dynamic relocation table:

```
PT_DYNAMIC (RVA 0x39875f0, file 0x39635f0):
  DT_RELA    0x3457080
  DT_RELASZ  0x50aba0
  DT_RELAENT 0x18
  DT_RELACOUNT 0x354ed
```

The RELA table is in segment 8 (file = RVA − `0x24000`), so file
`0x3433080`. It contains 220,284 entries, of which **218,349** are
`R_X86_64_RELATIVE` (`r_offset`, `r_addend`; the loader writes
`base + r_addend`). We built a map `r_offset → r_addend` and searched for
two relocated slots 8 bytes apart with `addend2 − addend1 = 0xD66A8`:

```
relative relocations: 218,349
adjacent +0xD66A8 hits: 0
adjacent -0xD66A8 hits: 0
```

The `0x326ea10` (`Executable` ClassInfo) is referenced from data tables
(file `0x33e2ee0`, `0x3725b80`, `0x3741dc0`, `0x3749c80`), not as a code
immediate; these are ClassInfo parent/table slots, not a vtable with the
leaked pair.

### 4.2 Raw data scan

A raw 8-byte scan of the data segments (R, RW, RW, R at file
`0x2ae4000`, `0x3138000`, `0x335c000`, `0x336f9f0`) for adjacent values
`v1, v2` with `|v2 − v1| = 0xD66A8` and both `< 0x3963c10` returned
**zero** hits. There is no module data table (vtable, MethodTable,
ClassInfo, function-pointer array) that contains this pair.

### 4.3 ASLR-space argument

The two regions shift by different deltas across the two boots:

- `0x80`/`0x88` (JSC heap): `-0xA2C000`
- `0x90`/`0x98` (JIT code): `+0x2A3B8000`

A single module mapping would shift all its pointers by the same base
delta. They do not. The `0x90`/`0x98` pair is therefore a different
mapping from the `0x80` JSC heap object. The `+0x2A3B8000` shift is
page-aligned and is consistent with a JIT executable-memory allocation,
not with the `0x80` heap.

### 4.4 Conclusion

The `0xD66A8` pair is **JIT code entry points**, not a WebKit module
vtable/MethodTable. The module base cannot be derived from it.

---

## 5. StructureID / header analysis

### 5.1 The `0x20` constant `0x0000000800005100`

Decoded as a JSCell header (JSCell layout: `StructureID` u32, then
`indexingTypeAndMisc` u8, `JSType` u8, `flags` u8, `cellState` u8):

```
StructureID = 0x00005100 (20736, 16-byte aligned)
indexingTypeAndMisc = 0x08
JSType = 0x00 (CellType)
flags = 0x00
cellState = 0x00
```

This is a valid JSCell header, not a size or a tagged pointer. It is
constant across boots because StructureIDs are deterministic offsets in
the structure heap, not ASLR-randomized addresses.

`StructureID.h` for `PLATFORM(PLAYSTATION)`:

- `structureHeapAddressSize = 128 * MB` (line 50–51).
- `StructureID::decode()` = `(startOfStructureHeap + (bits & 0x7FFFFFF))`
  (lines 128–133).
- `nukedStructureIDBit = 1` (line 63).

`StructureAlignedMemoryAllocator.cpp` lines 86–94 reserve the structure
heap with `OSAllocator::tryReserveUncommittedAligned(mappedHeapSize,
structureHeapAddressSize, ...)`, i.e. the base is **128 MB-aligned**.

So `StructureID 0x5100` decodes to `128MB_aligned_base + 0x5100`. The base
is not leaked. Candidate bases are `0x8_80000000` or `0x8_00000000`; the
leaked `0x80` pointer is not a Structure (see §5.2), so the `0x5100`
StructureID is not an addrof of the leaked object.

### 5.2 The `0x78` header `0x0080000000000047`

Decoded:

```
StructureID = 0x00000047 (71)
indexingTypeAndMisc = 0x00
JSType = 0x00 (CellType)
flags = 0x80
cellState = 0x00
```

`0x47 & 1 = 1`, so the **nuked bit is set**. `0x47` is also not 16-byte
aligned, which is impossible for a valid StructureID because the structure
heap base is 128 MB-aligned and Structures are 16-byte aligned. This is a
**nuked/freed cell header**, not a live StructureID.

The cell at `0x38` has the same nuked header and is mostly overwritten with the `0xaf` poison;
the cell at `0x78` retains its pre-free payload. The `0xaf` runs are the
JSC/bmalloc free-list poison. The object at `0xa0` (`0xac00000001`) and
`0xb8` (`0x21`) are further nuked headers (low bit 1) in the same freed
page.

### 5.3 Is the `0x80` pointer a Structure?

No. If `0x80` were a Structure, its address would be
`128MB_aligned_base + offset`, so its shift between boots would be a
multiple of `0x8000000` (128 MB). The observed shift is `-0xA2C000`
(10.7 MB), which is not a multiple of 128 MB. Therefore the `0x80` pointer
is **not** a Structure at a deterministic structure-heap offset. It is a
JSC heap/Gigacage object (the `JITCode`), a different mapping.

This is consistent with the `ExecutableBase` interpretation: `0x80` is
the `RefPtr<JITCode>` target, not a Structure.

---

## 6. Base-derivation assessment

| Goal | Possible? | Why |
|---|---|---|
| WebKit module base from `0x90`/`0x98` | **No** | Pair is JIT code; no module RELA/raw pair with delta `0xD66A8`; shifts with a different ASLR mapping. |
| JIT code region base from `0x90`/`0x98` | **Plausible** | Both are entry points in one JIT code block; `0x98` = `0x8_0689bcf0`; a 2/4 MB-aligned block base candidate is `0x8_06800000` (p1 is `0x172398` above it). Needs the JIT block layout to confirm. |
| JSC heap/Gigacage base from `0x80`/`0x88` | **Plausible but unconfirmed** | `0x80` is a `JITCode` object. Its offset in the JSC heap/Gigacage is not known statically; the `-0xA2C000` shift is not a 128 MB structure-heap multiple. |
| Structure address from `0x20` (`StructureID 0x5100`) | **Only if the structure heap base is known** | `Structure = base + 0x5100`; the 128 MB-aligned base is not leaked. |
| Structure address from `0x78` (`StructureID 0x47`) | **No** | Nuked/invalid ID (low bit set, not 16-byte aligned). |

No leaked value directly yields the WebKit module base.

---

## 7. Addrof usefulness

**What the leak gives:**

- The address of a `JITCode` object (`0x80`/`0x88`), a JSC heap/Gigacage
  allocation.
- Two JIT code entry points (`0x90`/`0x98`) inside that JITCode, with a
  stable `0xD66A8` call/construct offset.
- Stale `ExecutableBase`/`NativeExecutable` field contents from a
  freed/nuked JSCell.

**What it does not give:**

- The address of the leaked cell itself (the header is a nuked
  StructureID, not a pointer).
- The WebKit module base (the code pair is JIT code).
- A live JS object address. The `JITCode` is a native JSC object, not a
  JS-visible object; the `ExecutableBase` cell is freed.

**Can a JS-visible operation allocate it deterministically?**

Yes, indirectly: creating functions (`function f(){}`, `new Function`,
bound functions, native/host functions) allocates `FunctionExecutable` /
`JSFunction` / `NativeExecutable` cells and JIT code. The leaked cell is
an `ExecutableBase`-like cell in the JSC heap, so a function/JIT spray can
reuse the same IsoHeap/size class and JIT code region. But the leaked cell
is already freed; the leak is a **stale payload**, not a live anchor.

**Use as an oracle:**

The stable layout (same offsets, same `0xD66A8` delta across boots) makes
it a useful **heap/JIT grooming oracle**: if a controlled allocation
reclaims the freed cell, the `0x80`/`0x90` values should change to the
controlled JITCode/entry points or shift predictably. That is a candidate
path to a JSC heap/JIT base leak, but not a direct addrof.

**Blocker:** the code pointers are JIT code (separate ASLR), and the cell
is freed/nuked. There is no module base and no live-object pointer in the
leak.

---

## 8. Next check (one)

**Static check (no hardware):** disassemble the `ExecutableBase` and
`NativeExecutable` allocation/`createStructure` paths in
`dump/libSceNKWebKit.sprx` and confirm:

1. Whether a standalone `ExecutableBase` cell (size `0x28`, structure
   `CellType`, ClassInfo RVA `0x326ea10`) is ever allocated, or whether
   the only concrete objects are `NativeExecutable` (size `0x50`,
   `NativeExecutableType`) / `FunctionExecutable` / `ScriptExecutable`
   subclasses.
2. The `ExecutableBase::entrypointFor` / `JITCode::addressForCall` code
   that fills `m_jitCodeForCallWithArityCheck` /
   `m_jitCodeForConstructWithArityCheck`, and whether the call/construct
   entry points can legitimately be `0xD66A8` apart in one JITCode.
3. The `NativeExecutable` layout in this build (`sizeof = 0x50` from the
   ClassInfo) versus the leaked `0x28`/`0x30` cell, to settle whether the
   leaked cell is `ExecutableBase` or a freed `NativeExecutable` whose
   derived fields were overwritten by the free-list.

Useful RVAs to start from:

- `Executable` ClassInfo: RVA `0x326ea10`, file `0x3272a10`, size `0x28`.
- `NativeExecutable` ClassInfo: RVA `0x327a400`, file `0x327e400`,
  size `0x50`, parent `0x326ea10`.
- `Function` (JSFunction) ClassInfo: RVA `0x3270370`, file `0x3274370`,
  size `0x30`, parent `0x3277138`.
- `Object` ClassInfo: RVA `0x3277138`, file `0x327b138`, size `0x10`.

If the static check confirms a standalone `ExecutableBase`/JITCode
interpretation, the hardware follow-up is a known-pointer grooming
validation: spray functions/JIT code with a recognizable pattern, rerun
the 64×1 RGB APNG probe, and check whether the `0x80`/`0x90` values move
to the sprayed JITCode/entry points. If the static check instead shows the
cell must be `NativeExecutable`, adjust the candidate and repeat the
grooming with `NativeExecutable`-backed host functions.

---

## 9. PROVEN vs INFERRED

**PROVEN (static, from the binary/source):**

- `ExecutableBase` has exactly the four fields at `+0x08/+0x10/+0x18/+0x20`
  (`m_jitCodeForCall`, `m_jitCodeForConstruct`,
  `m_jitCodeForCallWithArityCheck`, `m_jitCodeForConstructWithArityCheck`).
- The `Executable` ClassInfo exists at RVA `0x326ea10`, size `0x28`,
  className `"Executable"`, parent none; `NativeExecutable` is at
  RVA `0x327a400`, size `0x50`, parent `0x326ea10`.
- The leaked `0x80`/`0x88` values are identical and the `0x90`/`0x98`
  values differ by exactly `0xD66A8` in both runs.
- The module's RELA table (218,349 `R_X86_64_RELATIVE` entries) and raw
  data segments contain no adjacent pair with delta `0xD66A8`.
- The `0x78` StructureID `0x47` has the nuked bit set and is not
  16-byte aligned; the structure heap is 128 MB-aligned with a
  `0x7FFFFFF` mask.
- The `0x80` pointer's shift `-0xA2C000` is not a multiple of 128 MB, so
  it is not a Structure at a deterministic structure-heap offset.

**INFERRED (layout/ASLR reasoning, not hardware-confirmed):**

- The leaked cell is a freed/nuked `ExecutableBase`-derived cell and the
  `0x90`/`0x98` pair is the JIT call/construct entry points of the
  `JITCode` at `0x80`.
- The `0x80` object is a `JITCode` in the JSC heap/Gigacage.
- The leak is a stale JSC heap/JIT pointer leak, not a module-base leak.
- The exact allocator adjacency (row-buffer tail vs adjacent JSC IsoHeap
  page) is uncertain.
- The grooming/addrof behavior is a hypothesis for the next check.

---

## 10. References

- Hardware data: `host.log` GET `/apng_result` for runs 1522/1523;
  summary in `research/hardware_results.md` 2026-12-06 entries.
- APNG report: `research/subagent_apng_oob.md`.
- `Source/JavaScriptCore/runtime/ExecutableBase.h` (fields at 240–243;
  `createStructure` at 104).
- `Source/JavaScriptCore/runtime/NativeExecutable.h` /
  `NativeExecutable.cpp` (ClassInfo, `TypeInfo(NativeExecutableType)`).
- `Source/JavaScriptCore/runtime/JSCell.h` (JSCell header layout).
- `Source/JavaScriptCore/runtime/StructureID.h`
  (`PLATFORM(PLAYSTATION)` 128 MB, nuked bit, decode/encode).
- `Source/JavaScriptCore/heap/StructureAlignedMemoryAllocator.cpp`
  (128 MB-aligned structure heap reservation).
- Binary:
  - `Executable` ClassInfo RVA `0x326ea10`, file `0x3272a10`,
    className string RVA `0x2f261a8`.
  - `NativeExecutable` ClassInfo RVA `0x327a400`, file `0x327e400`,
    className string RVA `0x2f485e6`.
  - `DT_RELA` RVA `0x3457080`, file `0x3433080`, size `0x50aba0`,
    220,284 entries / 218,349 RELATIVE.
