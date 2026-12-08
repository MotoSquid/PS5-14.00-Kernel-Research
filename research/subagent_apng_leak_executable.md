# APNG leak: `ExecutableBase` / `NativeExecutable` allocation and JIT entry-point audit

Follow-up to `research/subagent_apng_leak_object.md`. Static only; no
hardware, no commits, no changes to either APNG report or any exploit
file.

Input: the freed/nuked `ExecutableBase`-like cell in the 192-byte RGB
APNG leak (runs 1522/1523):

```
+0x00  0x0080000000000047   nuked JSCell header (StructureID 0x47, nuked bit)
+0x08  0x0000000880b27820   field 0
+0x10  0x0000000880b27820   field 1 (same value)
+0x18  0x0000000806972398   field 2
+0x20  0x000000080689bcf0   field 3  (field 2 - field 3 = 0xD66A8)
```

The previous report mapped these to `m_jitCodeForCall`,
`m_jitCodeForConstruct`, `m_jitCodeForCallWithArityCheck`,
`m_jitCodeForConstructWithArityCheck`. This audit tests that mapping and
the `0xD66A8` interpretation.

---

## 0. Short verdict

1. **A standalone `ExecutableBase` (0x28) is not allocated by JSC.**
   `ExecutableBase` has a protected constructor and no `create` method;
   the `Executable` ClassInfo (size 0x28) exists only as the base
   ClassInfo. The concrete allocations are `NativeExecutable` (0x50) and
   the `ScriptExecutable` subclasses `FunctionExecutable` (0x80),
   `ProgramExecutable` (0x68), `EvalExecutable` (0x70),
   `ModuleProgramExecutable` (0x70). The leaked cell is therefore a
   **freed concrete subclass**, most plausibly a freed
   `NativeExecutable` or `FunctionExecutable`.

2. **`0xD66A8` cannot be a legitimate call/construct entry-point delta
   inside one JITCode.** `ExecutableBase::entrypointFor(kind, arity)`
   selects the JITCode object by `kind` and then calls
   `JITCode::addressForCall(arity)`. `addressForCall` takes only
   `ArityCheckMode`; it does not know call vs construct. If
   `m_jitCodeForCall` and `m_jitCodeForConstruct` are the same JITCode,
   both entry points are identical. A `0xD66A8` delta requires **two
   different JITCode objects**, or stale/inconsistent fields in the freed
   cell.

3. The leaked `+0x08/+0x10` are identical while `+0x18/+0x20` differ.
   That is **inconsistent for a live `ExecutableBase`-derived object**:
   a live `NativeExecutable`/`FunctionExecutable` sets the cached entry
   points from the respective JITCode refs at creation
   (`NativeExecutable::finishCreation` lines 66–67). The inconsistency is
   direct evidence that the payload is **stale or partially overwritten**,
   not a coherent live object.

4. **A JS-reachable live placement in the over-read window is possible in
   principle but not deterministic.** The window is adjacent to a freed
   JSC IsoHeap page next to libpng's `big_row_buf`; JS can allocate
   `FunctionExecutable`/`JSFunction` (`new Function`, `eval`, function
   expressions) and `NativeExecutable` (bound functions, builtins), but
   the IsoHeap/native-heap page adjacency is not directly controllable
   from JS. The next check is a known-pointer grooming validation
   (`new Function` source-string marker + JITCode/entry-point change); if
   it fails, the lane closes on the allocator/page-adjacency blocker.

5. Short of a full addrof, the leak is still useful as a **JSC heap/JIT
   ASLR and heap-grooming oracle**: it reveals a `JITCode` object address
   and two JIT code entry points, and the stable layout lets a grooming
   experiment detect whether the freed page was reclaimed.

---

## 1. Source-level allocation audit

### 1.1 `ExecutableBase` is not instantiated

`Source/JavaScriptCore/runtime/ExecutableBase.h` (WebKit-7616.1.27.211.1):

```
class ExecutableBase : public JSCell {
protected:
    ExecutableBase(VM& vm, Structure* structure)
        : JSCell(vm, structure)
    {
    }
...
    static Structure* createStructure(VM& vm, JSGlobalObject* globalObject, JSValue proto)
    {
        return Structure::create(vm, globalObject, proto, TypeInfo(CellType, StructureFlags), info());
    }
...
protected:
    RefPtr<JITCode> m_jitCodeForCall;
    RefPtr<JITCode> m_jitCodeForConstruct;
    CodePtr<JSEntryPtrTag> m_jitCodeForCallWithArityCheck;
    CodePtr<JSEntryPtrTag> m_jitCodeForConstructWithArityCheck;
};
```

There is **no `create()`** and the constructor is `protected`; only
subclasses can construct it. `ExecutableBase.cpp` contains only
`s_info`, `destroy`, `dump`, and `hashFor` — no allocation. The
`Executable` ClassInfo exists for the inheritance chain and for
`createStructure`, but no JSC code allocates a bare `ExecutableBase`.

`NativeExecutable::create` is the concrete allocation path
(`Source/JavaScriptCore/runtime/NativeExecutable.cpp` lines 38–49):

```
NativeExecutable* NativeExecutable::create(VM& vm, Ref<JITCode>&& callThunk,
    TaggedNativeFunction function, Ref<JITCode>&& constructThunk,
    TaggedNativeFunction constructor,
    ImplementationVisibility implementationVisibility, const String& name)
{
    NativeExecutable* executable;
    executable = new (NotNull, allocateCell<NativeExecutable>(vm))
        NativeExecutable(vm, function, constructor, implementationVisibility);
    executable->finishCreation(vm, WTFMove(callThunk),
        WTFMove(constructThunk), name);
    ...
    return executable;
}
```

`allocateCell<NativeExecutable>` uses `sizeof(NativeExecutable)`. The
ClassInfo `staticClassSize` confirms 0x50.

`ScriptExecutable` and its subclasses (`FunctionExecutable`,
`ProgramExecutable`, `EvalExecutable`, `ModuleProgramExecutable`) use
their own `create()`/`allocateCell<T>` paths and their own ClassInfo
sizes. `WebAssemblyExecutable` is conditional on WebAssembly; the p572
capability survey and the project notes indicate WebAssembly is absent
on this 14.00 WebView, so it is not a candidate.

### 1.2 Exact ClassInfo RVAs / file offsets / sizes

Segment 3 is `file = RVA + 0x4000` (PT_LOAD: file `0x3138000`, vaddr
`0x3134000`). All ClassInfo objects below are in segment 3.

| Class | ClassInfo RVA | file offset | `staticClassSize` | parent |
|---|---:|---:|---:|---:|
| `Executable` (`ExecutableBase`) | `0x326ea10` | `0x3272a10` | `0x28` | none |
| `NativeExecutable` | `0x327a400` | `0x327e400` | `0x50` | `0x326ea10` |
| `ScriptExecutable` | `0x327ebf0` | `0x3282bf0` | `0x48` | `0x326ea10` |
| `FunctionExecutable` | `0x326edd0` | `0x3272dd0` | `0x80` | `0x327ebf0` |
| `ProgramExecutable` | `0x327d6a0` | `0x32816a0` | `0x68` | `0x326f2a8` |
| `EvalExecutable` | `0x326e920` | `0x3272920` | `0x70` | `0x326f2a8` |
| `ModuleProgramExecutable` | `0x327a310` | `0x327e310` | `0x70` | `0x326f2a8` |

The `className` string addends (segment 1, file = RVA + `0x4000`):

| Class | className string RVA | file offset |
|---|---:|---:|
| `Executable` | `0x2f261a8` | `0x2f2a1a8` |
| `NativeExecutable` | `0x2f485e6` | `0x2f4c5e6` |
| `ScriptExecutable` | `0x2f5a855` | `0x2f5e855` |
| `FunctionExecutable` | `0x2ef0871` | `0x2ef4871` |
| `ProgramExecutable` | `0x2f75373` | `0x2f79373` |
| `EvalExecutable` | `0x300dabb` | `0x3011abb` |
| `ModuleProgramExecutable` | `0x2f382d3` | `0x2f3c2d3` |

The `Executable` ClassInfo's `staticClassSize` is 0x28, but that is the
**base size**, not an allocated object. The smallest concrete
`ExecutableBase` subclass is `NativeExecutable` at 0x50; the
`ScriptExecutable` subclasses are 0x48–0x80.

TypeInfo corroboration: RVA `0x56830` is
`b8 00 08 00 00 c3` (`mov eax, 0x800; ret`). `0x800` is the TypeInfo
blob for `NativeExecutableType` (8) with zero indexing/flags, consistent
with `NativeExecutable::createStructure` using
`TypeInfo(NativeExecutableType, StructureFlags)`. This is supporting
evidence, not a unique signature (other code also uses `0x800`).

### 1.3 CFI-thunk caveat

The ClassInfo `MethodTable` entries are not always the real functions.
For example, the `NativeExecutable` `MethodTable` entry 0 (destroy) is
RVA `0x18ac0`, which is a thunk:

```
00018ac0  e9 0b be e4 00   jmp 0xe688d0
00018ac5  cc ...
```

The target `0xe688d0` is not a clean function prologue (the bytes there
are a math/float routine), so the thunk is a CFI/indirect-call stub, not
a direct alias of `NativeExecutable::destroy`. This is why the exact
`NativeExecutable::create`/`finishCreation` RVAs are not reliably
recoverable by simple ClassInfo-method mapping. The **ClassInfo sizes,
parents, and field offsets are reliable**; the method addresses are
CFI-obfuscated.

The source-level allocation sizes (0x50 / 0x80 / 0x68 / 0x70) are the
sizes used by `allocateCell<T>`; they are confirmed by the ClassInfo
`staticClassSize` fields.

---

## 2. `entrypointFor` / `JITCode::addressForCall` audit

### 2.1 `entrypointFor` selects the JITCode by kind, not the entry point

`ExecutableBase::entrypointFor` (`ExecutableBase.h` lines 147–177):

```
CodePtr<JSEntryPtrTag> entrypointFor(CodeSpecializationKind kind, ArityCheckMode arity)
{
    if (arity == MustCheckArity) {
        switch (kind) {
        case CodeForCall:
            if (CodePtr result = m_jitCodeForCallWithArityCheck)
                return result;
            break;
        case CodeForConstruct:
            if (CodePtr result = m_jitCodeForConstructWithArityCheck)
                return result;
            break;
        }
    }
    CodePtr result = generatedJITCodeFor(kind)->addressForCall(arity);
    if (arity == MustCheckArity) {
        switch (kind) {
        case CodeForCall: m_jitCodeForCallWithArityCheck = result; break;
        case CodeForConstruct: m_jitCodeForConstructWithArityCheck = result; break;
        }
    }
    return result;
}
```

`generatedJITCodeFor(kind)` returns `m_jitCodeForCall` for `CodeForCall`
and `m_jitCodeForConstruct` for `CodeForConstruct` (lines 121–127).

### 2.2 `addressForCall` is kind-independent

`JITCode::addressForCall(ArityCheckMode)` is virtual and takes **only**
the arity mode (`JITCode.h` line 195). The implementations:

- `DirectJITCode::addressForCall(ArityCheckMode arity)`
  (`JITCode.cpp` lines 252–261):
  - `ArityCheckNotRequired` → `m_addressForCall`
  - `MustCheckArity` → `m_withArityCheck`
- `NativeJITCode::addressForCall(ArityCheckMode)`
  (`JITCode.cpp` lines 281–285) → `m_addressForCall`.

The call/construct kind is **not** an input. Therefore, for one JITCode
object, `addressForCall(MustCheckArity)` returns the same value whether
called for call or construct.

### 2.3 What `NativeExecutable::finishCreation` does

`NativeExecutable.cpp` lines 61–74:

```
void NativeExecutable::finishCreation(VM& vm, Ref<JITCode>&& callThunk,
    Ref<JITCode>&& constructThunk, const String& name)
{
    Base::finishCreation(vm);
    m_jitCodeForCall = WTFMove(callThunk);
    m_jitCodeForConstruct = WTFMove(constructThunk);
    m_jitCodeForCallWithArityCheck =
        m_jitCodeForCall->addressForCall(MustCheckArity);
    m_jitCodeForConstructWithArityCheck =
        m_jitCodeForConstruct->addressForCall(MustCheckArity);
    m_name = name;
    ...
}
```

The two cached entry points are computed from the two JITCode refs at
creation time.

### 2.4 Consequence for the `0xD66A8` delta

- If `m_jitCodeForCall == m_jitCodeForConstruct`, then
  `m_jitCodeForCallWithArityCheck == m_jitCodeForConstructWithArityCheck`.
  The leak's `+0x08 == +0x10` but `+0x18 != +0x20` is **not** a coherent
  live state.
- If `m_jitCodeForCall != m_jitCodeForConstruct`, the two JITCode objects
  can have different `addressForCall(MustCheckArity)` results, and the
  delta can be any value, including `0xD66A8`. But then the leak's
  `+0x08 == +0x10` would be inconsistent with the two JITCode refs.
- A `0xD66A8` delta **inside one JITCode** is not produced by
  `addressForCall`; the kind does not select an entry point inside a
  JITCode.

The only ways to get the leaked combination are:

1. The `+0x08/+0x10` fields are **not** the JITCode refs (the object is a
   different class/layout), or
2. The object is **freed/stale**, and the JITCode refs and cached entry
   points come from different times or were partially overwritten
   (e.g., one JITCode ref was overwritten to equal the other, while the
   entry points remained from the original different JITCode objects).

Given the nuked StructureID and the `0xaf` poison around the cell, (2) is
the most plausible. The previous report's "both call and construct share
the same JITCode, and the delta is the call/construct entry-point offset
inside the JIT code block" is **incorrect**: one JITCode has one
arity-check entry point, not two.

### 2.5 What code/JIT layout could produce `0xD66A8` between two JITCode objects?

Two different JITCode objects (e.g., a `DirectJITCode` for call and a
separate `DirectJITCode` for construct) can have their
`m_withArityCheck` pointers in the same executable-memory allocator but
in different code blocks. The delta `0xD66A8` (877,736 bytes) is the
distance between their generated entry points. This is consistent with
the leak's `0x90`/`0x98` being in the JIT executable region
(`0x8_06...`) and shifting together by `+0x2A3B8000` across boots, while
the `0x80` JSC heap object shifts by `-0xA2C000`.

So the delta is a **JIT-code-block separation**, not a call/construct
offset inside one JITCode.

---

## 3. JS-reachable live allocations

### 3.1 What JS can allocate

| Operation | JSC allocation | ClassInfo size | Notes |
|---|---|---:|---|
| `function f(){}` | `JSFunction` (0x30) + `FunctionExecutable` (0x80) | 0x30 / 0x80 | FunctionExecutable created on first parse; JSFunction holds it |
| `new Function(...)` | `FunctionExecutable` (0x80) + `JSFunction` (0x30) | 0x80 / 0x30 | New source; JIT code after execution |
| `eval("...")` | `ProgramExecutable` (0x68) or `EvalExecutable` (0x70) | 0x68 / 0x70 | Can be freed after eval |
| `Function.prototype.bind` | cached `NativeExecutable` (0x50) + `JSBoundFunction` (0x30) | 0x50 / 0x30 | `vm.getBoundFunction` returns a VM-cached NativeExecutable; not a fresh allocation per bind |
| builtins (`Array.prototype.map`, `print`, DOM bindings) | `NativeExecutable` (0x50) at VM init | 0x50 | Persistent, not JS-created per call |
| JIT tiering | `JITCode` C++ objects + executable memory | — | `FunctionExecutable` gets baseline/DFG/FTL JITCode refs |

`WebAssembly` is absent on this 14.00 WebView (p572 capability survey;
the project notes do not list WebAssembly as available), so
`WebAssemblyExecutable` is not a candidate.

### 3.2 Can a live candidate be in the over-read window?

The over-read window is in the **native heap** next to libpng's
`big_row_buf` (76 bytes for the RGB 1×1 sub-frame). The leaked JSCells
are in a **JSC IsoHeap page** adjacent to the row buffer's page (the
`0xaf` poison is the JSC/bmalloc free-list fill; the `0x47`/`0x5100`/
`0x21` headers are JSCell headers). The hardware layout is stable across
boots, so the adjacency is deterministic enough to leak the same freed
page.

To place a **live** object in the window, the live object must be in the
page that the over-read reaches. The page is currently a **freed**
IsoHeap page (nuked headers, poison). A JS allocation of the same
IsoHeap type/size can, in principle, reclaim the freed page/slot before
the APNG decode. The uncertainty is whether the allocator reuses **that**
page/slot and whether the row buffer's page remains adjacent after the
reclaim.

The lane is therefore **plausible but not deterministic**:
- `FunctionExecutable` (0x80) is easy to allocate with `new Function`/
  `eval` and can be kept alive in a JS array.
- `NativeExecutable` (0x50) is mostly allocated at VM init; JS-created
  bound functions reuse a cached NativeExecutable, so they are less
  useful for a fresh reclaim.
- `JSFunction` (0x30) is easy to allocate and keep alive; its layout is
  JSCell + Butterfly + `m_executable` + `m_scope`, not the
  ExecutableBase four-field layout, but it is a candidate for a
  known-pointer marker in the window.

### 3.3 Blocker if the reclaim fails

If the over-read window still shows the same nuked `0x47` cell and the
same `0xD66A8` pair after a targeted `new Function`/`eval` spray, the
blocker is:

> The over-read window is adjacent to a **freed** JSC IsoHeap page whose
> slot is not reclaimed by the JS-visible allocation before the APNG
> decode, and the native-heap/JSC-IsoHeap page adjacency is not
> controllable from JS. The leak remains a stale-page oracle, not a live
> addrof.

This is a named blocker; it does not require a new primitive to close.

---

## 4. Known-pointer grooming validation (JS only, no hardware yet)

If the operator wants to test the live-reclaim hypothesis, this is the
minimal validation. It is a normal page; no exploit chain.

### 4.1 Allocate

1. Create a global array `keep = []`.
2. For `i = 0; i < N` (N = 256–1024), do:
   ```
   let f = new Function("return 'GALB_MARKER_" + i + "_0x123456789ABCDEF0';");
   f();              // force baseline JIT / populate JITCode refs
   keep.push(f);
   ```
   This allocates a `FunctionExecutable` (0x80), a `JSFunction` (0x30),
   and JIT code. The unique source string is stored in the
   `FunctionExecutable`'s source/name fields.
3. Optionally also create `eval` bodies (`ProgramExecutable` 0x68 /
   `EvalExecutable` 0x70) with the same marker to cover those size
   classes.

### 4.2 Decode

Build the same 64×1 RGB APNG (hidden default image, `fcTL` 1×1 after
`IDAT`), draw it, and `getImageData(0,0,64,1)`. Recover the 192 exact
bytes as in the APNG report.

### 4.3 Identify

- **Marker hit:** search the 192 bytes for the ASCII marker
  `GALB_MARKER_` or the 8-byte pattern `0x123456789ABCDEF0`. If present,
  a live `FunctionExecutable`/source string was placed in the window.
- **Header change:** the leaked `+0x00` StructureID should change from
  the nuked `0x47` to a **non-nuked** StructureID (low bit 0), or the
  `0x20`/`0x38` headers should change to a live `FunctionExecutable`/
  `JSFunction` structure offset.
- **Field change:** the four base fields should change from
  `+0x08 == +0x10`, `+0x18 != +0x20` to a **consistent** live state:
  - if `+0x08 == +0x10`, then `+0x18 == +0x20`;
  - if `+0x08 != +0x10`, the two entry points may differ, but the JITCode
    refs and entry points should be consistent with the new function's
    JIT tiering.

### 4.4 Success / failure

- **Success:** the marker appears, the header is live, and the
  JITCode/entry-point fields change consistently. The leak is then a
  live JSC object placement and a candidate addrof (the leaked JITCode/
  entry points are known relative to the sprayed function).
- **Failure:** the window still shows the nuked `0x47` cell and the same
  `0xD66A8` pair after the spray. The lane closes on the blocker in
  §3.3; do not spend more boots on the same spray without a new
  allocator/page-adjacency argument.

### 4.5 Size classes to try

- `FunctionExecutable` 0x80 (functionExecutableSpace)
- `ProgramExecutable` 0x68 / `EvalExecutable` 0x70
  (programExecutableSpace/evalExecutableSpace)
- `NativeExecutable` 0x50 (nativeExecutableSpace; harder to force a fresh
  allocation — use `Function.prototype.bind` or a builtin that creates a
  host function, but most are VM-cached)
- `JSFunction` 0x30 (objectSpace; easy to allocate, different layout)

The leaked cell's visible size (0x28/0x30) is the base subobject, not the
full cell; try the 0x50/0x80 classes first, then the 0x30 JSFunction
class for the marker.

---

## 5. Usefulness short of a full addrof

| Use | Value | Evidence |
|---|---|---|
| JSC heap/JIT ASLR | `0x80` is a `JITCode` object in the JSC heap/Gigacage; `0x90`/`0x98` are JIT code entry points. The leak reveals addresses in both mappings. | The two regions shift by different ASLR deltas (`-0xA2C000` vs `+0x2A3B8000`). |
| JIT code pointer | A code pointer in the JIT executable region (`0x8_06972398` / `0x8_0689bcf0`). | The `0xD66A8` pair is consistent with two JITCode objects' arity-check entry points. |
| Heap-grooming oracle | The stable layout lets a spray experiment detect whether the freed IsoHeap page was reclaimed (header/field changes). | The hardware layout is stable across boots; the cell is freed/nuked. |
| Module base | **No.** | No module RELA/raw pair with delta `0xD66A8`; the code pair is JIT code, not module text. |
| Full addrof of a live JS object | **No, as-is.** | The leaked cell is freed/nuked; the header is a StructureID, not a pointer; the JITCode/entry points are native, not the JS object address. |

---

## 6. Candidate table

| # | Candidate | Size | Evidence for | Evidence against | Verdict |
|---|---|---:|---|---|---|
| 1 | Freed `NativeExecutable` | 0x50 | Base four fields match `ExecutableBase`; call/construct JITCode can share one JITCode (identical `+0x08/+0x10`); native executable is a plausible builtin/internal cell | The entry points should be identical if the JITCode refs are identical (live state); the leaked pair differs, so the payload is stale; `NativeExecutable` is usually persistent/VM-cached, so a freed one is less likely than a freed `FunctionExecutable` | **Top candidate** |
| 2 | Freed `FunctionExecutable` | 0x80 | Base four fields match; call/construct JITCode can be different, so `+0x18/+0x20` can differ; `new Function`/`eval` can free/reallocate | `+0x08/+0x10` identical is less likely for a live FunctionExecutable; the cell size 0x80 is larger than the visible window; the freed cell's subclass fields are stale | **Strong alternative** |
| 3 | Freed `ProgramExecutable` / `EvalExecutable` | 0x68 / 0x70 | Base four fields match; eval can free/reallocate | Same `+0x08/+0x10` inconsistency; eval executables are often short-lived | Possible |
| 4 | Standalone `ExecutableBase` | 0x28 | ClassInfo `Executable` size 0x28; base layout match | **No `create`/allocation in JSC**; protected constructor; only base ClassInfo | **Ruled out** |
| 5 | `JITCode` C++ object | — | `0x80`/`0x90` are JITCode/entry points | `JITCode` is `ThreadSafeRefCounted`, not a JSCell; vtable at `+0x00`, not the leaked header | Ruled out |
| 6 | Other JSCell (`Structure`, `PropertyTable`, `JSFunction`) | 0x28–0x30 | Same size class | Layout does not match two refs + two code pointers; `Structure` type is `StructureType`, not the leaked type | Unlikely |

The top candidates are **freed `NativeExecutable`** and **freed
`FunctionExecutable`**; the base layout is the same for both, and the
stale payload prevents a definitive subclass identification.

---

## 7. PROVEN vs INFERRED

**PROVEN (source + ClassInfo data):**

- `ExecutableBase` has no `create`; it is not instantiated standalone.
- Concrete ClassInfo sizes: `NativeExecutable` 0x50, `ScriptExecutable`
  0x48, `FunctionExecutable` 0x80, `ProgramExecutable` 0x68,
  `EvalExecutable` 0x70, `ModuleProgramExecutable` 0x70; `Executable`
  base 0x28.
- Exact ClassInfo RVAs/file offsets in §1.2.
- `ExecutableBase::entrypointFor` selects the JITCode by kind and calls
  `addressForCall(arity)`; `JITCode::addressForCall` takes only the arity
  mode, not the call/construct kind.
- `NativeExecutable::finishCreation` caches the two entry points from the
  two JITCode refs; identical refs ⇒ identical entry points.
- The leaked `+0x08 == +0x10` with `+0x18 != +0x20` is inconsistent for a
  live `ExecutableBase`-derived object; the payload is stale/partially
  overwritten.
- The module's RELA/raw data has no adjacent pair with delta `0xD66A8`;
  the pair is JIT code, not module text.

**INFERRED (allocator/JS behavior, not hardware-confirmed):**

- The leaked cell is a freed `NativeExecutable` or `FunctionExecutable`;
  the exact subclass is ambiguous.
- The `0x80` object is a `JITCode`; the `0x90`/`0x98` are two JITCode
  objects' arity-check entry points.
- A `new Function`/`eval` spray can reclaim the freed IsoHeap page and
  place a live object in the over-read window.
- The known-pointer grooming validation is the next step; its success is
  not guaranteed.

---

## 8. Next check

**Known-pointer grooming validation (JS only, no hardware yet):** run the
§4 spray (`new Function`/`eval` with a unique `GALB_MARKER_...` source
string, `N` = 256–1024, keep the functions alive, force JIT), then decode
the 64×1 RGB APNG and check the 192-byte window for:

1. the ASCII marker or the `0x123456789ABCDEF0` pattern;
2. a non-nuked StructureID at `+0x00` (low bit 0);
3. a consistent JITCode/entry-point state (`+0x08 == +0x10` ⇒
   `+0x18 == +0x20`, or a new coherent pair).

If all three change, the leak is a live JSC placement and a candidate
addrof. If the window is unchanged, close the lane on the §3.3 blocker:
the freed IsoHeap page is not reclaimed by the JS-visible allocation
before the APNG decode, and the native-heap/IsoHeap adjacency is not
controllable from JS.

A cheaper static pre-check, if desired: use the ClassInfo `staticClassSize`
and the `FunctionExecutable`/`NativeExecutable` allocation paths to
confirm which IsoHeap page the freed cell belongs to (the nuked
StructureID is not usable, so this may require the runtime allocator
state; the grooming validation is the more direct test).

---

## 9. References

- Previous reports: `research/subagent_apng_oob.md`,
  `research/subagent_apng_leak_object.md`.
- `Source/JavaScriptCore/runtime/ExecutableBase.h` (fields 240–243;
  `entrypointFor` 147–177; `createStructure` 104).
- `Source/JavaScriptCore/runtime/ExecutableBase.cpp` (no allocation;
  `s_info`, `destroy`, `dump`, `hashFor`).
- `Source/JavaScriptCore/runtime/NativeExecutable.cpp`
  (`create` 38–49; `createStructure` 56–59; `finishCreation` 61–74).
- `Source/JavaScriptCore/jit/JITCode.h` (`addressForCall` 195;
  `DirectJITCode` 259–273; `NativeJITCode` 276–285).
- `Source/JavaScriptCore/jit/JITCode.cpp`
  (`DirectJITCode::addressForCall` 252–261;
  `NativeJITCode::addressForCall` 281–285).
- Binary ClassInfo RVAs/file offsets: §1.2.
- Binary `NativeExecutable` MethodTable CFI-thunk example:
  RVA `0x18ac0` (`jmp 0xe688d0`), illustrating the CFI-obfuscated method
  addresses.

---

## 9. Hardware result (2026-12-06, run 1524)

The grooming validation ran in the Guide and **failed to reclaim**:

```
P0=ff0000  NZ=89  UNIQ=26
MARKER=a-1/h-1/b-1/B-1
HDR=4700000000008000 d0838b8008000000 d0838b8008000000 98a3703d08000000 f03c633d08000000
```

No ASCII/binary marker; the JSCell header is still the nuked `0x47`
(`0x0080000000000047`); the stale `ExecutableBase`-like payload remains
(identical `0x80/0x88` JITCode refs, `0x90/0x98` entry points with the
`0xD66A8` delta). The spray changed some unrelated heap bytes but did not
reclaim the freed JSC IsoHeap page adjacent to libpng’s `big_row_buf`.

**Conclusion:** the APNG RGB OOB is real, exact, and stable, but the
over-read window is a freed JSC IsoHeap page that a JS spray does not reclaim
deterministically. It is a stale JSC heap/JIT pointer leak and a heap-grooming
oracle, not a live-object addrof. Close the addrof lane unless a new
allocator/page-adjacency argument appears.
