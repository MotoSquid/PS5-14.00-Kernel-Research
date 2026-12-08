# Subagent report — the WebCore `0x2d8` "helper" vs. a stale `CanvasRenderingContext2D*`

Status: **read-only static analysis.** No hardware, no console, no commit, no push.
Binary: `dump/libSceNKWebKit.sprx` (PS5 14.00 WebKit, `Neko.1400`,
WebKit-7616.1.27.211.1). Follow-up to `research/subagent_canvas_slot_confusion.md`
(§4/§10); that file is not modified.

Conventions: module base 0 = RVA. For the RX/RO/RW LOADs
**file offset = RVA + 0x4000** (re-verified from the program headers: RX off
`0x4000`/vaddr `0`, RO off `0x2ae4000`/vaddr `0x2ae0000`, RW off `0x3138000`/
vaddr `0x3134000`). All RVAs below are module-relative; on console the address
is `module_base + RVA` (ASLR slide is a runtime constant, irrelevant to the
static offsets). Vtable/data pointers were resolved through the RELA table
(`DT_RELA = 0x3457080`, `RELACOUNT = 218349`, `R_X86_64_RELATIVE` addends).

Tags: **PROVEN** = re-derived from the bytes here. **INFERRED** = follows from
the proven parts + WebKit structure. **HYPOTHESIS** = needs the named check.

---

## 1. Short verdict

**The premise in the prompt / prior report is false, and the lane is dead for a
read primitive: the `0x2d8` object is a `RenderGrid`, and its constructor does
overwrite `+0x70/+0x7c` — it move-copies the first `0x38` bytes of the
renderer's `RenderStyle` into `+0x50..+0x88`, so `+0x70 = style+0x20` and
`+0x78 = style+0x28`. The stale `self+0x80` state pointer never survives.**

Concretely:

1. **Identity (PROVEN).** The `0x2d8` allocation at `0x25ae408` + ctor
   `0x25ef890` is a **renderer**, not an Inspector/style helper:
   * its vtable is `0x31ed5a0`; vtable slot `+0x68` = `0x26016d0`, which
     returns the strings `"RenderGrid"`, `"RenderGrid (positioned)"`,
     `"RenderGrid (floating)"`, `"RenderGrid (relative positioned)"`,
     `"RenderGrid (generated)"` (RO strings `0x2f09496`, `0x2fc0622`,
     `0x2fae62f`, `0x2f4d5ac`, `0x2f9ab39`). That is `RenderGrid::renderName()`.
   * the allocation site is inside a **renderer factory** `0x25ae300` that
     switches on `([style+8] & 0x1f)` = `Style::Display`. Jump table
     `0x312e7ac` has 23 entries; tag 16/17 builds `RenderFlexibleBox`
     (ctor `0x2531aa0`, vtable `0x31e1e00`, `renderName` = `0x25c3d90` →
     `"RenderFlexibleBox"` `0x2ef7a7f`), tag **19/20 builds this `RenderGrid`**
     (size `0x2d8`), tag 18/22 returns null. Tags 19/20 are
     `DisplayType::Grid` / `InlineGrid`, i.e. `display:grid|inline-grid`.
2. **The `+0x70/+0x7c` myth (PROVEN refutation).** Ctor chain
   `0x25ef890 → 0x2500a90 → 0x2674770 → 0x25ae210` ends in
   `jmp 0x278d4e0` with `rsi = rdx` (the ctor's `RenderStyle&&` argument) and
   `rdi = this+0x50`. `0x278d4e0` copies 7 qwords `style+0x00..0x38` to
   `this+0x50..0x88` (nulling the owned source pointers at
   `style+0x00/0x10/0x18/0x28/0x30`). Therefore:
   `obj+0x70 = style+0x20`, `obj+0x78 = style+0x28`,
   **`obj+0x7c = high32(style+0x28)`** — never the value `1` from the context
   ctor, and `obj+0x70` is never `self+0x80`.
3. **Consequence for `getTransform()` (PROVEN code path).** `0x1fe6f70`
   computes `state = [obj+0x70] + [obj+0x7c]*0x1c0 − 0x150` and reads 48 bytes
   there. With `[obj+0x70] = style+0x20` (a non-pointer-derived raw value) and
   `[obj+0x7c] = high32(style+0x28)`, the address is a style-derived wild
   address, not an in-object read at `obj+0xf0`.
4. **Earlier blocker (PROVEN).** Even before the getter, the generated JS
   binding type-checks the wrapped C++ object's vtable and executes **`ud2`**
   on a foreign vtable. Both audited bindings do it: `getTransform`
   (`0x11ad5f7..0x11ad61a` → `ud2 @ 0x11ad741`) and `getContextAttributes`
   (`0x11932a6..0x11932b1` → `ud2 @ 0x11933ab`). A `RenderGrid` vtable
   (`0x31ed5a0`) is far outside the accepted 24-slot canvas window below
   `0x3186ef8`, so the first canvas API call on the stale wrapper is SIGILL.
   **This also invalidates the prior report's "safe `getContextAttributes()`
   discriminator".**
5. **Answer to the decision question: (c) nothing usable.** There is no
   controlled read, no arbitrary-address read, and not even a reliable
   non-crashing leak. Blockers, in order of arrival: (i) binding `is<>` gate
   `ud2`; (ii) if a gate-free path is ever found the ctor still replaces
   `+0x70/+0x7c` with `RenderStyle` internals, so the read is a wild/untargeted
   address (size 0 → `int3 @ 0x1fe7018`, otherwise `SIGSEGV` or an
   uncontrollable heap read).

---

## 2. Q1 — full map of the `0x2d8` object

### 2.1 Allocation / factory (PROVEN)

```
025ae300  ...                         ; RenderObject/Element renderer factory, rdi=sret out,
                                      ;   rsi=Node&, rdx=RenderStyle&&, ecx=flags
025ae3c3  488b5608        mov rdx,[r14+8]          ; r14 = rdx = style
025ae3c7  89d0            mov eax,edx
025ae3c9  241f            and al,0x1f              ; DisplayType
025ae3cb  3c16            cmp al,0x16
025ae3cd  ...             jump table @ 0x312e7ac
...
025ae408  bf d8 02 00 00  mov edi,0x2d8            ; tag 19/20 (Grid/InlineGrid)
025ae40d  e8 5e 7a d7 fd  call 0x325e70            ; WTF::fastMalloc (bmalloc class 0x43)
025ae412  48 89 c7        mov rdi,rax
025ae415  4c 89 fe        mov rsi,r15              ; Node&
025ae418  4c 89 f2        mov rdx,r14              ; RenderStyle&&  <-- also the 0x38-byte source
025ae41b  49 89 c4        mov r12,rax
025ae41e  e8 6d 14 04 00  call 0x25ef890            ; RenderGrid ctor
```

Size `0x2d8` is in bmalloc class `0x43` (`0x2c1..0x300`), i.e. it can reclaim
the freed `0x2c8` canvas-context chunk. `0x325e70` is the generic fast
allocator, no type handle (unchanged from the prior report).

### 2.2 Constructor chain and every write (PROVEN)

| step | function | writes |
|---|---|---|
| 1 | `0x26b20e0` (deepest base) | `[obj]=0x3206d20`; `[obj+0x08]=0`; `[obj+0x10]=` Node's renderer-tagged rare-data pointer (`lock inc [rcx]` @ `0x26b2165`); **`vmovups [obj+0x18],ymm0` zeroes `0x18..0x38`** @ `0x26b2170`; `[obj+0x38]` flag bits @ `0x26b2176..` |
| 2 | `0x25ae210` (`RenderObject`) | `[obj]=0x31fd180` @ `0x25ae238`; `[obj+0x3c] = ([obj+0x3c] & 0xfe000000) \| (flags&0x3f)` @ `0x25ae240..246`; **`vmovups [obj+0x40],xmm0` zeroes `0x40..0x50`** @ `0x25ae24a`; **`0x278d4e0(this+0x50, style)` move-copies `0x38` bytes** @ `0x25ae250..261` |
| 3 | `0x2674770` (`RenderBox`) | `call 0x25ae210`; `[obj]=0x31fcbc0` @ `0x2674788`; `[obj+0x88]=0` @ `0x267478b` |
| 4 | `0x2500a90` (`RenderBlock`) | `call 0x2674770`; `[obj]=0x31ef340`, then `0x31ec1e0` if the type-check passes @ `0x2500ae7`; **zero `[obj+0x90..0xc8]`** (`vmovups [rax],ymm0` / `[rax+0x18],ymm0`, `rax=obj+0x90`) @ `0x2500ad8/0x2500add` |
| 5 | `0x25ef890` (`RenderGrid`) | `call 0x2500a90`; `[obj]=0x31ed5a0` @ `0x25ef8bb`; `call 0x24a43d0(obj+0xc8, obj)` @ `0x25ef8be`; `[obj+0x140]=obj+0xc8` @ `0x25ef8c3`; then the writes in §2.3 |

**Nothing in steps 1–5 writes `+0x69..+0x6f`; the only writer of `+0x70/+0x78`
is the `0x278d4e0` move in step 2.**

### 2.3 The `0x38`-byte move `0x278d4e0` (PROVEN — this is the load-bearing fact)

```
0278d4e0  mov rax,[rsi]     ; mov [rsi],0   ; mov [rdi],rax      -> dest+0x00 = src+0x00, src nulled
0278d4ed  mov rax,[rsi+8]   ;               ; mov [rdi+8],rax    -> dest+0x08 = src+0x08
0278d4f5  mov rax,[rsi+0x10]; mov [rsi+0x10],0; mov [rdi+0x10],rax
0278d505  mov rax,[rsi+0x18]; mov [rsi+0x18],0; mov [rdi+0x18],rax
0278d515  mov rax,[rsi+0x20];               ; mov [rdi+0x20],rax -> dest+0x20 = src+0x20
0278d51d  mov rax,[rsi+0x28]; mov [rsi+0x28],0; mov [rdi+0x28],rax
0278d52d  mov rax,[rsi+0x30]; mov [rsi+0x30],0; mov [rdi+0x30],rax
```

`rdi = obj+0x50`, `rsi = style`. Mapping onto 32-bit accesses the stale canvas
wrapper performs (state pointer at `+0x70`, size at `+0x7c`):

| object offset | value after ctor | source |
|---:|---|---|
| `+0x50` | `style+0x00` | owned pointer (moved) |
| `+0x58` | `style+0x08` | scalar (contains `Display` in low 5 bits; `[style+8]&0x1f` is the factory tag) |
| `+0x60` | `style+0x10` | owned pointer |
| `+0x68` | `style+0x18` | owned pointer |
| **`+0x70`** | **`style+0x20`** | raw value, **source not nulled** (scalar / borrowed) |
| **`+0x78`** | **`style+0x28`** | owned pointer (source nulled) ⇒ `+0x7c = high32(style+0x28)` |
| `+0x80` | `style+0x30` | owned pointer |

Independent confirmation that `+0x50` is the embedded `RenderStyle`: the
class getter `0x8e010` is literally `lea rax,[rdi+0x50]; ret`, a class
method at `0x25fecde` does `mov rcx,[rdi+0x50]; lea rax,[rdi+0x50];
mov rax,[rcx+0x28]; call 0x27b9f60` (dereferences the style's first member),
and the base destructor `0x26747a0` destroys `[rbx+0x50]` with
`call 0x199590`. That destructor releases exactly the members at
`+0x00/+0x10/+0x18/+0x28/+0x30` (refcount decrement + `fastFree`) and never
touches `+0x08` or `+0x20` — the same five-vs-two split as the move
constructor. So `RenderStyle` is a `0x38`-byte value embedded by value in
`RenderObject` at `+0x50` (`style()` = `this+0x50`), `+0x08`/`+0x20` are
scalars/borrowed values, and `+0x28` is an owned heap pointer.

### 2.4 The `+0xc8` member built by `0x24a43d0` (PROVEN)

`0x24a43d0(rdi=obj+0xc8, rsi=obj)` calls `0x24f7c00(obj+0xc8, obj)` then writes
its own tail. Total extent **`+0xc8..+0x140` (`0x78` bytes)**.

```
024f7c09  mov [rdi],rsi                 ; +0xc8 = owner back-pointer (obj)
024f7c10  vmovups [rdi+0x10],xmm0       ; +0xd8, +0xe0 = 0
024f7c15  mov edi,0x20 ; call 0x325e70  ; fastMalloc(0x20) sentinel node
024f7c1f  mov [rax],rax                 ; node[0]  = node
024f7c22  mov [rax+8],rax               ; node[8]  = node
024f7c26  mov [rax+0x10],rax            ; node[0x10]=node
024f7c2a  mov word [rax+0x18],0x101     ; node[0x18] flags
024f7c30  mov [rbx+0x10],rax            ; +0xd8 = node
024f7c34  mov qword [rbx+0x20],0        ; +0xe8 = 0
024f7c3c  mov word  [rbx+0x28],0        ; +0xf0 = 0
024f7c42  mov qword [rbx+8],0           ; +0xd0 = 0
024f7c4d  mov [rbx+0x20],rax            ; +0xe8 = node
024f7c51  mov byte  [rbx+0x28],1        ; +0xf0 = 1
024a43e2  vmovups [rbx+0x30],xmm0       ; +0xf8 = 0
024a43e7  mov qword [rbx+0x40],0        ; +0x108 = 0
024a43ef  mov byte  [rbx+0x48],1        ; +0x110 = 1
024a43f7  vmovups [rbx+0x50],ymm0       ; +0x118..+0x138 = 0
024a43fc  mov qword [rbx+0x70],0        ; +0x138 = 0
```

Semantics (INFERRED from use): a WTF list/hash collection (0x20 sentinel,
`0x101` flags) plus a `Vector` of `0x18`-byte elements at `+0x118` — i.e. the
grid's item/area bookkeeping. Its destructor `0x2603300(obj+0xc8)` walks the
lists at `+0x68/+0x70` (obj `+0x130/+0x138`) and frees the `+0x118` buffer.
`0x24a4410` (size accessor) reads `[rdi+0x50]`/`[rdi+0x5c]` (obj `+0x118/+0x124`),
and `0x24a4510` grows it with `0x18`-byte elements. The related larger grid
subobject is the one destroyed by `0x2602f70(obj+0x148)`.

The derived ctor also stores `[obj+0x140]=obj+0xc8`, `[obj+0x1c8]=obj+0xc8`,
`[obj+0x1d0]=obj`, `[obj+0x290]=obj`, and initialises grid limits
`[obj+0x2ac]=0x0000000400000001`, `[obj+0x2b4]=2`, `[obj+0x2a4]=` (a pair
derived from two `0x2784b70` calls = `-1,000,000`/global, clearly grid track
limits). `[obj+0x2c0..0x2d0]` is zeroed (`vmovups [rbx+0x2c0],xmm0` @
`0x25ef9fb`, `dword [rbx+0x2d0]=0` @ `0x25efa03`).

### 2.5 Layout table (`RenderGrid`, `sizeof = 0x2d8`)

| offset | size | content | provenance |
|---:|---:|---|---|
| `+0x00` | 8 | vtable `0x31ed5a0` | store `0x25ef8bb` |
| `+0x08` | 8 | 0 / base scratch | `0x26b20f1` |
| `+0x10` | 8 | Node renderer back-ref (tagged) | `0x26b2168` |
| `+0x18..0x38` | 0x20 | **zeroed** | `0x26b2170` |
| `+0x20` | 8 | **0** (inside the zeroed range) | `0x26b2170` |
| `+0x38` | 4 | base flags | `0x26b2176` |
| `+0x3c` | 4 | flags (bits 25–31 preserved) | `0x25ae246` |
| `+0x40..0x50` | 0x10 | **zeroed** | `0x25ae24a` |
| `+0x50..0x88` | 0x38 | **`RenderStyle` value (move from arg)** | `0x25ae250`+`0x278d4e0` |
| `+0x70` | 8 | **`style+0x20`** (raw) | `0x278d4e0` |
| `+0x78` | 8 | **`style+0x28`** (owned pointer) | `0x278d4e0` |
| `+0x88` | 8 | 0 | `0x267478b` |
| `+0x90..0xc8` | 0x38 | **zeroed** | `0x2500add` |
| `+0xc8..0x140` | 0x78 | grid-collection member (§2.4) | `0x24a43d0` |
| `+0x140` | 8 | `obj+0xc8` back-pointer | `0x25ef8c3` |
| `+0x148` | 2 | `1` | `0x25ef8da` |
| `+0x14a..0x150` | — | 0 | `0x25ef8e3` |
| `+0x150/58/60/68` | 1 each | 0 | `0x25ef8ea..ff` |
| `+0x170..0x1b0` | 0x40 | **zeroed** | `0x25ef90a..91a` |
| `+0x1c8` | 8 | `obj+0xc8` | `0x25ef922` |
| `+0x1d0` | 8 | `obj` | `0x25ef929` |
| `+0x1d8..0x1e8` | 0x10 | zeroed | `0x25ef934/93c` |
| `+0x1f8..0x290` | 0x98 | **zeroed** (overlapping ymm stores) | `0x25ef946..96e` |
| `+0x290` | 8 | `obj` | `0x25ef96e` |
| `+0x298` | 8 | 0 | `0x25ef975` |
| `+0x2a4` | 8 | grid limit pair | `0x25ef9e3` |
| `+0x2ac` | 8 | `0x0000000400000001` | `0x25ef9ea` |
| `+0x2b4` | 4 | 2 | `0x25ef9f1` |
| `+0x2c0..0x2d0` | 0x10 | **zeroed** | `0x25ef9fb` |
| `+0x2d0` | 4 | 0 | `0x25efa03` |
| `+0x2d4..0x2d8` | 4 | untouched tail | — |

---

## 3. Q2 — class, and the `+0xf0..+0x120` bytes

**Class:** `WebCore::RenderGrid` (PROVEN via `renderName()` slot `+0x68` =
`0x26016d0` → the five `"RenderGrid …"` strings; the display-type factory maps
its tag 19/20 to exactly this ctor/size). Base chain
`0x26b20e0 → 0x25ae210 → 0x2674770 → 0x2500a90` = `RenderObject` →
`RenderBox` → `RenderBlock` (semantic names INFERRED from the vtable
inheritance and `renderName`), `0x25ef890` = `RenderGrid`.

**`+0xf0..+0x120` after the ctor** (PROVEN from §2.4; `??` = **not written by
the ctor chain**, i.e. the bytes of the previous occupant of the `0x2c8`
chunk):

| bytes | content |
|---|---|
| `+0xf0` | `01` |
| `+0xf1` | `00` |
| `+0xf2..0xf8` | `?? ?? ?? ?? ?? ??` (stale) |
| `+0xf8..0x100` | `00` × 8 |
| `+0x100..0x108` | `??` × 8 (stale — no writer) |
| `+0x108..0x110` | `00` × 8 |
| `+0x110` | `01` |
| `+0x111..0x118` | `??` × 7 (stale) |
| `+0x118..0x138` | `00` × 0x20 |
| `+0x138..0x140` | `00` × 8 |

So the six doubles `getTransform()` would return if it ever read
`obj+0xf0..0x120` are: `{0x??…0001, 0.0, stale64, 0.0, 0x??…01??, 0.0}` —
mostly zeros plus 21 stale bytes. **None of the 21 stale bytes is a foreign
pointer**: they are the previous occupant's own bytes. In the exploit
scenario the previous occupant is the freed `CanvasRenderingContext2D`, whose
`+0xf0/+0x100/+0x111` are inside `State[0]` (`+0x80..+0x240`), i.e. the
attacker's own transform/style state. This is a self-read, not a leak.

**But this region is now unreachable anyway:** `getTransform` never computes
`state = self+0x80`, because `+0x70` is `style+0x20`, not the stale
`self+0x80` (§4). The `0xf0..0x120` answer is included only to close the
question.

---

## 4. Q3 — can JS influence these bytes at allocation time?

* **`+0x70/+0x7c` (the ones that matter): NO.** They are `RenderStyle+0x20`
  and `high32(RenderStyle+0x28)` of the element's computed style at the moment
  `display:grid` is attached. They are chosen by the style system, not by any
  JS-settable value. The only way JS moves them is by changing the element's
  style; there is no CSS property that makes `RenderStyle+0x20` an arbitrary
  64-bit value or `RenderStyle+0x28` an arbitrary pointer.
* **`+0xf0..+0x120` (the stale holes): partially, but uselessly.** Before
  freeing context A the attacker can `setTransform`/`lineWidth`/`fillStyle`,
  which writes `State[0]` at `+0x80..+0x240`, hence the stale bytes at
  `+0xf2..0xf8`, `+0x100..0x108`, `+0x111..0x118` of the recycled chunk. That
  is *own* data, and nothing consumes it once `+0x70` has been overwritten.
* **`+0xc8..0x140` member: NO at allocation time.** Every field in the range
  is a ctor constant / zero / sentinel (`0x24a43d0`+`0x24f7c00`). The member is
  later populated by the grid layout engine with `RenderBox*`s (when the
  grid's children are laid out), not from JS-supplied bytes. No JS API writes
  into `+0xc8..0x140` during `createRenderer`.

---

## 5. Q4 — is the `0x2d8` helper synchronously JS-reachable?

**YES, and more cleanly than the prior "getContext-adjacent" guess.**
The site is not canvas-adjacent semantically; `0x1ece910` (the prior report's
"canvas dispatch") is a *renderer-create* virtual (slot `0x31ce798` in the
`Element` vtable family) that calls the same factory. The real path is:

```
JS: el.style.display = 'grid'   (or 'inline-grid')
  → style recalc
  → RenderTreeBuilder / Element::createElementRenderer
  → factory 0x25ae300, tag = style.display = 19/20
  → fastMalloc(0x2d8) @ 0x25ae408
  → RenderGrid ctor 0x25ef890
```

Forcing layout synchronously (`offsetHeight`, `getBoundingClientRect`,
`appendChild`) runs this on the WebContent main thread, so the reclaim of a
just-freed `0x2c8` context chunk is controllable in time. Factory callers
(PROVEN call sites of `0x25ae300`): `0x1ce2c5b`, `0x1eca068`, `0x1ecc541`,
`0x1ecea74`, `0x1eceab1`, `0x1ee5cfe`, `0x1ef6441`, `0x1efefa1`,
`0x1f536b5`, `0x1f60f6c`, `0x1f6472e`, `0x1f7735e`, `0x1fa25c1`, `0x1fc24eb`,
`0x1fc25f4`. The `0x1ec…` ones are the Element/createRenderer family; the
`0x1f5…`/`0x1f6…` ones are the flex/grid/text style paths.

Caveat: free the context *first*, then attach the grid, otherwise the grid
allocates elsewhere; and many other `0x43` allocations happen during style
recalc, so this wants a groomed spray, not a single element.

---

## 6. Q5 — (a) read/leak, (b) arbitrary read, or (c) nothing?

**(c) Nothing usable.** Two independent, PROVEN blockers:

### Blocker A — the ctor destroys the stale state metadata (primary)

`[obj+0x70]`/`[obj+0x7c]` are *not* "not written". They are written by the
`0x38`-byte `RenderStyle` move (`0x25ae210` → `0x278d4e0`):

```
obj+0x70 = RenderStyle+0x20   (raw 64-bit, source not nulled)
obj+0x78 = RenderStyle+0x28   (owned pointer, source nulled)
obj+0x7c = high32(RenderStyle+0x28)
```

`getTransform()` (`0x1fe6f70`) then does:

```
1fe6fa5  mov eax,[rsi+0x7c]        ; N
1fe6fa8  test rax,rax
1fe6fab  je 1fe7018                ; int3  (size 0)
1fe6fad  mov rcx,[rsi+0x70]        ; P = style+0x20
1fe6fb1  imul rax,rax,0x1c0
1fe6fc5  lea rsi,[rcx+rax-0x150]   ; P + 0x70 + (N-1)*0x1c0
1fe6fcd  call 0x1cb050             ; copy 48 bytes
```

* if `high32(RenderStyle+0x28) == 0` → `N=0` → `int3` trap at `0x1fe7018`;
* otherwise `N` is the high dword of a heap pointer (tens of thousands) and
  the read is `P + 0x70 + (N-1)*0x1c0`, many KB–MB away from `P` — an
  untargetable address whose only "leak" would be a random heap page, or a
  fault;
* there is **no** value of a JS-settable style that makes `P` an arbitrary
  address.

Note also that the *state size* is `high32(style+0x28)`, not `style+0x28`;
this alone makes the "controlled `N=1`" case unreachable.

`RenderStyle+0x20` is a *raw* value (the move deliberately does not null it,
unlike the five owned pointers at `+0x00/0x10/0x18/0x28/0x30`); it is either a
small bitfield/scalar (⇒ low invalid address ⇒ `SIGSEGV`) or a borrowed
pointer (⇒ the random-heap read above). Either way it is **not**
`self+0x80`.

### Blocker B — the JS binding type gate `ud2`s first (even earlier)

The generated bindings validate the wrapped C++ object, not just the JS
wrapper:

`getTransform` (`JSCanvasRenderingContext2D.prototype.getTransform`):

```
11ad5f7  mov rsi,[rdx+0x18]        ; wrapped C++ pointer
11ad5fb  mov rax,[rsi]             ; its vtable
11ad5fe  lea rcx,[rip+0x1fd9909]   ; 0x3186ef8  (canvas-family anchor = end of window)
11ad601  sub rcx,rax
11ad605  ror rcx,5
11ad609  cmp rcx,0x17              ; window of 24 classes x 32 bytes
11ad60d  ja 0x11ad741              ; ud2
11ad612  mov edi,0x810101
11ad617  bt edi,ecx
11ad61a  jae 0x11ad741             ; ud2
11ad620  cmp byte [rsi+0x1c],1
...
11ad657  call 0x1fe6f70            ; the C++ getter
```

`getContextAttributes` (`0x1193220`):

```
1193297  mov rdx,[r12+0x18]        ; wrapped C++ pointer
11932a3  lea rcx,[rip+0x1ff3c55]   ; 0x3186ef8
11932a6  mov rax,[rdx]
11932ad  cmp rcx,0x17
11932b1  ja 0x11933ab              ; ud2
...
11932ee  add rdx,0x2c0             ; m_settings
```

Canvas vtables written by the context ctor are `0x3186cf8` (final primary) and
`0x3186dd0` (secondary) (`0x1fdd83a/0x1fdd83d`); the accepted window is
`[0x3186c18, 0x3186ef8]`. The `RenderGrid` vtable `0x31ed5a0` is far outside
(and above) the anchor, so `sub rcx,rax` underflows and the `ja` fires → `ud2`.

**Consequence:** any canvas method/property binding on a stale wrapper whose
slot was reclaimed by a non-canvas `0x43` object raises **SIGILL before any
memory access**. This retroactively invalidates the prior report's
"`getContextAttributes()` is the safe discriminator" and "`fillStyle` reads
`+0x7c/+0x70`" oracle: those C++ bodies are only reached when the wrapped
object already passes the canvas type check.

The only C++ consumer that bypasses the gate is the wrapper's own
`ref()`/`deref()`/finalizer, which reads `+0x20` (`m_canvas`). For a
`RenderGrid`, `+0x20` is **0** (`vmovups [obj+0x18],ymm0` @ `0x26b2170` zeroes
`0x18..0x38`), so the GC path is a null dereference (`SIGSEGV`), not a
controlled call.

---

## 7. Q6 — oracle / blocker / next surface

### No safe oracle exists for a leak

There is no JS trigger sequence that returns foreign bytes:

* `getContextAttributes()` → `ud2` (`0x11933ab`) because the wrapped vtable is
  not canvas-family.
* `getTransform()` → `ud2` (`0x11ad741`) at the same gate; if it were somehow
  bypassed, the getter's address is style-derived and wrong (`int3` or fault).
* `fillStyle`/`lineWidth`/`globalAlpha` → same gate.
* GC/`deref()` → null `m_canvas` (`+0x20 == 0`) → `SIGSEGV`.

`CanvasRenderingContext2D::getTransform` (`0x1fe6f70`) has exactly **one**
caller in the module — the generated binding at `0x11ad65c`. There is no
C++-side (gate-free) caller of the transform getter, so there is no alternate
path to the 48-byte read.

So the only deterministic observable is a **crash**, and even that is
ambiguous:

| shape | expected |
|---|---|
| stale wrapper + reclaim with `RenderGrid`, call any canvas method | `SIGILL` (RIP at `0x11ad741` / `0x11933ab`), no dereference |
| same, but GC collects the wrapper | `SIGSEGV` at `deref()` reading `+0x20 == 0` |
| same-type reclaim (another `CanvasRenderingContext2D`) | no crash; `getContextAttributes()` returns the new context's real settings — this is the only usable *positive control* for the allocator, not an exploit |

A hardware "beacon" that distinguishes the states is therefore: `RIP` at the
`ud2` site (foreign reclaim) vs. normal dictionary/`DOMMatrix` result
(same-type reclaim). That is a lab oracle only; it leaks nothing.

### Named blocker

> **The `0x2d8` reclaiming object's ctor move-copies `RenderStyle+0x00..0x38`
> into `obj+0x50..0x88` (`0x25ae210` → `0x278d4e0`), so the stale canvas
> state pointer/size at `+0x70/+0x7c` are replaced by `RenderStyle+0x20` and
> `high32(RenderStyle+0x28)`. Separately, the generated canvas bindings
> validate the wrapped C++ vtable and `ud2` on the `RenderGrid` vtable
> `0x31ed5a0` before any getter runs.**

### Next static surface

1. **Binding-gate census (highest value, immediately actionable).** Enumerate
   every `JSCanvasRenderingContext2D`/`JSOffscreenCanvasRenderingContext2D`
   generated binding and check whether it does the
   `anchor 0x3186ef8 / 0x17 / bt 0x810101` check (or an equivalent) before
   touching `[wrapper+0x18]`. Two of the three "safe" methods already fail.
   Any binding that omits it is the only usable oracle left in the canvas
   lane.
2. **C++-only stale consumers.** Find any code that holds a raw
   `CanvasRenderingContext2D*`/`CanvasRenderingContext2DBase*` across the free
   and consumes it without going through a JS binding: e.g. `CanvasBase`
   clients, `CanvasPattern`/`CanvasGradient` back-references, or the
   `HTMLCanvasElement` rendering path if it caches the context outside
   `element+0x100`. This is the only way to reach `+0x70`/`+0x7c` at all.
3. **If the canvas lane is fully gated, drop it.** The `0x43`-bucket
   type-confusion idea needs a *C++-side* consumer. The ResourceHandle family
   (`0x2c8`, valid vtables at `+0x00`) and the painting object (`0x300`) are
   the other `0x43` candidates, but each needs a consumer that is not
   type-checked at a binding boundary.
4. **Sub-question left open (not a primitive).** Resolve
   `RenderStyle+0x20`/`+0x28` exactly. If `+0x20` is ever a borrowed pointer
   and `high32(+0x28)` is small, the getter would perform an *uncontrolled*
   heap read; this still cannot be targeted and is unreachable behind
   Blocker B, so it is not worth console time.

---

## 8. PROVEN vs INFERRED

**PROVEN (bytes re-derived here)**

* `0x25ae300` is a 23-tag factory over `([style+8] & 0x1f)`; jump table
  `0x312e7ac`; tag 19/20 → `mov edi,0x2d8` @ `0x25ae408` → ctor `0x25ef890`.
* Tag 16/17 creates `RenderFlexibleBox` (vtable `0x31e1e00`,
  `renderName` `0x25c3d90` → `"RenderFlexibleBox"`); tag 19/20 creates the
  `0x2d8` class whose `renderName` is `0x26016d0` → `"RenderGrid …"`.
* The full ctor chain `0x26b20e0 → 0x25ae210 → 0x2674770 → 0x2500a90 →
  0x25ef890`, with the write set of §2.2 and the `0x38`-byte move
  `0x278d4e0` from the 2nd ctor argument (`RenderStyle`) into `+0x50..0x88`.
  `obj+0x70 = style+0x20`, `obj+0x78 = style+0x28`.
* `[obj+0x20] = 0` (zeroed by `0x26b2170`).
* `+0xc8..0x140` member layout and the `0x20` sentinel (`0x24f7c00`).
* `+0xf0..0x120` write/omit pattern of §3.
* `getTransform` arithmetic (`0x1fe6fa5..0x1fe6fcd`): read =
  `[obj+0x70] + 0x70 + (N-1)*0x1c0`, `N = [obj+0x7c]`, `N==0` → `int3`.
* The canvas binding vtable gate + `ud2` in `getTransform` (`0x11ad5f7..`) and
  `getContextAttributes` (`0x11932a6..`); anchor `0x3186ef8`, window 24×32.
* Context ctor writes `+0x70 = self+0x80`, `+0x78 = 0x0000000100000001`
  (`0x1fdd7dd/0x1fdd7e1`).

**INFERRED**

* Semantic names of the base classes (`RenderObject`/`RenderBox`/`RenderBlock`)
  and of the `+0xc8` member (grid item/area collection). The identities of
  `RenderGrid`/`RenderFlexibleBox` are PROVEN via `renderName`.
* `RenderStyle+0x20` type (raw scalar/borrowed pointer; not nulled on move).
* The factory being `RenderTreeBuilder::createRenderer` / an
  `Element::createElementRenderer` override (the display-type switch and the
  `Node&`/`RenderStyle&&` signature make this the only consistent meaning).
* That *all* canvas bindings carry the `is<>` gate (two verified; the
  generated-binding template suggests yes).

---

## 9. Corrections to the prior reports

1. `subagent_canvas_slot_confusion.md` §4: "ctor `0x25ef890` + base
   `0x2500a90` do **not** write `+0x70/+0x7c`" is **wrong**. `0x25ae210`
   (in the chain) writes them from `RenderStyle+0x20/+0x28`.
2. Same file §4/§10 and `subagent_canvas_alias_confusion.md`: the `0x2d8`
   helper is not an Inspector/style helper — it is a `RenderGrid`, and the
   `0x1ece910` "getContext-adjacent canvas dispatch" is a renderer-create
   virtual (its address is merely near `HTMLCanvasElement::getContext`).
3. `subagent_canvas_slot_confusion.md` §6/§9: `getContextAttributes()` is
   **not** a safe discriminator — the binding `ud2`s on a foreign vtable
   before reading `+0x2c0`. The same applies to every canvas getter/setter
   named in that table, so the "foreign reclaim with zeroed metadata" cases
   are not observable as data; they are `SIGILL`.

---

*End of report. Static only; no hardware, no console, no commit.*
