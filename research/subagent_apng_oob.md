# APNG frame OOB read on PS5 14.00 — audit of `p572.html`

Target: `dump/libSceNKWebKit.sprx`, PS5 14.00 WebKit (`Neko.1400`,
`WebKit-7616.1.27.211.1`).
Method: static only. Module-relative RVA throughout; file offset =
RVA + `0x4000` for the segments used (verified below). Runtime VA =
`targets.ap - 0x3145ab0` + RVA. No hardware was run, nothing was committed.

---

## 0. Short verdict

**The APNG frame OOB read is real on 14.00, and `p572.html` reaches it.**

It is the exact bug later fixed upstream as WebKit bug **321753**,
`[non-cocoa][fuzz] OOB read in APNG with hidden default image`, commit
**56c0a88ac8** (2026-09-01), with layout tests
`LayoutTests/fast/images/apng-hidden-first-frame-narrow.html` and
`...-offset.html`. The 14.00 binary matches the **pre-fix** WebKit
`7616.1.27.211.1` source and contains the vulnerable code; the 2026-09
fix is on main/glib and is not in this Sony branch (verified in the
binary).

The mechanism:

1. `acTL` before `IDAT` declares 1 frame and sets `m_frameIsHidden = true`.
2. `IDAT` is the hidden default image. It is decoded by the main libpng
   stream into `m_frameBufferCache[0]`, a full-canvas **512×1**
   `ImageBackingStore` (2048 bytes, `memset 0`).
3. `fcTL` **after** `IDAT` (1×1 at 0,0) passes every geometry check, clears
   `m_frameIsHidden`, and `processingStart()` creates a **new libpng stream
   whose IHDR is the 1×1 frame** (width/height copied from `fcTL`).
4. `fdAT` feeds that 1×1 stream. In `rowAvailable`, `m_currentFrame` is
   still 0 and the frame has no interlace buffer, so the decoder takes
   `row = rowBuffer` and then writes **`size().width()` = 512 pixels** into
   the full-size frame buffer, reading 512 pixels from a row buffer that
   only holds 1 pixel. That is a 2044-byte native heap over-read.
5. The frame's `frameRect` is still the full 512×1 because `initFrameBuffer`
   is only called for `m_currentFrame != 0`. `drawImage` therefore draws the
   whole 512×1 buffer, and `getImageData(0,0,512,1)` exposes the over-read
   bytes to JS.

The `getImageData` read itself is **not** out of bounds: the canvas
`ImageBuffer` is exactly 512×4 = 2048 bytes and the read is exactly 2048
bytes. The OOB is in the decoder's row write.

There is **no write primitive** in this path. The destination of the row
write is the full-size frame buffer; the source is the small libpng row.
The separate `frameComplete()` LCMS `cmsDoTransform(..., rect.maxX())`
OOB write (upstream commit 5b391e6) is **not compiled in this build**:
`headerAvailable` has no `png_get_iCCP`/LCMS calls and the image has no
LCMS strings.

**Important qualifier on `p572` as written:** it builds an **RGBA**
(color type 6) APNG. The RGBA row path stores pixels through
`ImageBackingStore::setPixel`, which premultiplies by alpha in 8-bit. The
RGB bytes are therefore quantised by the alpha byte, and alpha=0 pixels are
erased. `p572` is a valid bug demonstrator and a coarse heap oracle, but it
is **not** a reliable exact addrof as written.

**The same bug with color type 2 (RGB, no alpha) is lossless.** The
no-alpha branch of `rowAvailable` does
`*address = 0xFF000000 | r<<16 | g<<8 | b`, forcing opaque alpha and
bypassing premultiplication entirely. `getImageData` of that canvas returns
the exact 3-byte groups. This is the useful primitive and the basis of the
probe proposal in §9.

---

## 1. Module mapping and source match

### 1.1 Program headers

`dump/libSceNKWebKit.sprx` is a raw ELF64 (no section headers). Relevant
`PT_LOAD`s:

| # | file offset | vaddr (RVA) | filesz | flags |
|---|---|---|---|---|
| 0 | `0x4000` | `0x0` | `0x2adc66e` | RX |
| 1 | `0x2ae4000` | `0x2ae0000` | `0x653d70` | R |
| 3 | `0x3138000` | `0x3134000` | `0x220908` | RW |
| 7 | `0x335c000` | `0x3358000` | `0x110b0` | RW |

All four have **file = RVA + `0x4000`**. (Segment 8 has a different
offset and is not used here.) Every address below is an RVA; add `0x4000`
for the file offset, and add the runtime base for the VA.

### 1.2 Source agreement

The public tag exists and its `PNGImageDecoder.cpp` matches the binary:

- `Source/WebCore/platform/image-decoders/png/PNGImageDecoder.cpp`
  at `WebKit-7616.1.27.211.1`.
- Binary libpng version string `1.6.51` at RVA `0x2f5b48a`
  (file `0x2f5f48a`, inside the rodata segment).
- Binary APNG chunk names `acTL`, `fcTL`, `fdAT` at RVA `0x301dcc0`
  (file `0x3021cc0`), the `apngChunks[]` array passed to
  `png_set_keep_unknown_chunks`.

The binary code shape, member offsets, constants and call graph match the
tag source. Where the tag source and the fix commit differ, the binary
follows the tag (vulnerable) version — see §5.

---

## 2. Exact code path (RVAs / file offsets)

All RVAs below are in `libSceNKWebKit.sprx`; file = RVA + `0x4000`.
Disassembly was produced with Capstone over the raw file at the text
segment base.

### 2.0 Function map (PNG decoder)

| Function | RVA | file |
|---|---:|---:|
| `PNGImageDecoder::readChunks` (acTL/fcTL/fdAT) | `0x106c020` | `0x1070020` |
| `PNGImageDecoder::processingFinish` (frameComplete inlined) | `0x106b9c0` | `0x106f9c0` |
| `PNGImageDecoder::processingStart` | `0x106c610` | `0x1070610` |
| `PNGImageDecoder::rowAvailable` (free wrapper + inlined member) | `0x106cc30` | `0x1070c30` |
| `PNGImageDecoder::headerAvailable` | `0x106d5a0` | `0x10715a0` |
| `ScalableImageDecoderFrame::initialize` | `0x1062820` | `0x1066820` |
| `ImageBackingStore::setSize` / `clear` (inlined) | inside `0x1062820` | — |
| `rowAvailable` registered callback address | `0x106cc30` | `0x1070c30` |
| `frameHeader` registered callback address | `0x106cad0` | `0x1070ad0` |

The `png_set_progressive_read_fn(m_png, this, frameHeader, rowAvailable, 0)`
call in `processingStart` is at RVA `0x106c6c9`; its two `lea`s resolve to
`0x106cad0` and `0x106cc30`:

```
0106c6b2  45 31 e4              xor  r12d, r12d
0106c6b5  48 8d 15 14 04 00 00  lea  rdx, [rip+0x414]   ; frameHeader
0106c6bc  48 8d 0d 6d 05 00 00  lea  rcx, [rip+0x56d]   ; rowAvailable
0106c6c3  45 89 e0              mov  r8d, r12d          ; 0
0106c6c6  48 89 de              mov  rsi, rbx           ; this
0106c6c9  e8 e2 dd a6 01        call 0x2ada4b0          ; png_set_progressive_read_fn
```

### 2.1 `acTL` — 1 frame, default image hidden

`readChunks` starts at RVA `0x106c020`.

```
0106c02e  81 3e 61 63 54 4c     cmp  dword ptr [rsi], 0x4c546361  ; "acTL"
0106c034  0f 85 ce 00 00 00     jne  ...
0106c03a  48 83 7e 10 08        cmp  qword ptr [rsi+0x10], 8
0106c03f  0f 85 c3 00 00 00     jne  ...
0106c045  80 bf 9b 00 00 00 00  cmp  byte ptr [rdi+0x9b], 0     ; m_hasInfo
0106c04c  0f 85 2f 01 00 00     jne  ...
0106c052  80 bf 98 00 00 00 00  cmp  byte ptr [rdi+0x98], 0     ; m_isAnimated
0106c059  0f 85 22 01 00 00     jne  ...
...
0106c0e1  80 bf 99 00 00 00 00  cmp  byte ptr [rdi+0x99], 0     ; m_frameInfo
0106c0e8  75 07                 jne  ...
0106c0ea  c6 87 9a 00 00 00 01  mov  byte ptr [rdi+0x9a], 1     ; m_frameIsHidden = 1
0106c0f1  3b 47 24              cmp  eax, dword ptr [rdi+0x24] ; frameCount vs cache size
0106c0f4  0f 84 87 00 00 00     je   ...
0106c0fa  48 83 c7 18           add  rdi, 0x18                 ; m_frameBufferCache
0106c0fe  48 89 c6              mov  rsi, rax
0106c101  e8 2a 04 00 00        call 0x106c530                 ; Vector::resize(frameCount)
```

`m_frameCount` is stored at `+0xa0`, `m_playCount` at `+0xa8`,
`m_isAnimated` at `+0x98`, `m_frameInfo` at `+0x99`, `m_frameIsHidden`
at `+0x9a`, `m_hasInfo` at `+0x9b`. `acTL`'s 8-byte check and
`!m_frameCount || > 0x7fffffff` handling are present.

### 2.2 `IDAT` default image — full-canvas, zeroed frame buffer

`IDAT` is decoded by the main libpng stream before any `fcTL`. In
`rowAvailable` the frame buffer is initialised lazily:

- `m_currentFrame` is 0 (never incremented yet).
- `m_frameBufferCache[0].isInvalid()` is true, so:

```
0106cd85  49 8b 4e 78           mov  rcx, [r14+0x78]   ; m_reader
0106cd89  4c 89 f7              mov  rdi, r14
0106cd8c  48 8b 09              mov  rcx, [rcx]        ; m_reader->m_png
0106cd8f  48 89 4d a8           mov  [rbp-0x58], rcx
0106cd93  ff 50 28              call qword ptr [rax+0x28] ; isSizeAvailable()
0106cd96  84 c0                 test al, al
0106cd98  74 06                 je   ...
0106cd9a  49 8b 46 64           mov  rax, [r14+0x64]   ; this->m_size (w,h)
0106cd9e  eb 02                 jmp  ...
0106cda0  31 c0                 xor  eax, eax
0106cda2  48 89 45 c0           mov  [rbp-0x40], rax   ; IntSize size = size()
0106cda6  48 8b 7d 90           mov  rdi, [rbp-0x70]   ; &m_frameBufferCache[current]
0106cdaa  48 8d 75 c0           lea  rsi, [rbp-0x40]   ; &size
0106cdae  41 0f b6 56 51        movzx edx, byte ptr [r14+0x51] ; m_premultiplyAlpha
0106cdb3  e8 68 5a ff ff        call 0x1066820         ; ScalableImageDecoderFrame::initialize
```

`m_size` is at `this+0x64` (width at `+0x64`, height at `+0x68`).
`headerAvailable` writes it at RVA `0x106d674`:

```
0106d674  48 c1 e0 20           shl  rax, 0x20
0106d678  44 89 e1              mov  ecx, r12d
0106d67b  48 09 c1              or   rcx, rax
0106d67e  49 89 4e 64           mov  qword ptr [r14+0x64], rcx   ; m_size = {w,h}
0106d682  41 c7 46 6c 03 00 00 00  mov dword ptr [r14+0x6c], 3    ; SizeAvailable
```

`ScalableImageDecoderFrame::initialize` (RVA `0x1062820`) allocates the
`ImageBackingStore` and `ImageBackingStore::setSize` allocates
`size.area()*4` bytes and `memset`s them to zero:

```
0106c28c1  49 c1 e2 02           shl  r12, 2            ; area * 4
0106c2966  89 c2                 mov  edx, eax          ; area
0106c2968  31 f6                 xor  esi, esi
0106c296a  48 c1 e2 02           shl  rdx, 2
0106c296e  e8 2d 9c a7 01        call 0x2ada5a0         ; memset(pixels, 0, area*4)
```

For a 512×1 canvas that is **2048 bytes**, zeroed, and
`ImageBackingStore::setSize` also sets
`m_frameRect = IntRect(IntPoint(), m_size)` — i.e. the **full** canvas.
`initFrameBuffer` is only invoked from the invalid-buffer path when
`m_currentFrame != 0`; `rowAvailable` checks that at RVA `0x106cece`
(`mov ecx,[r14+0x84]; test rcx,rcx; je ...`) before calling
`0x1066750`. For frame 0 it is not called, so the frame rect stays full.

### 2.3 `fcTL` — geometry is validated and 1×1 passes

`fcTL` branch starts at RVA `0x106c108`:

```
0106c108  81 3e 66 63 54 4c     cmp  dword ptr [rsi], 0x4c546366  ; "fcTL"
0106c10e  75 69                 jne  ...
0106c110  48 83 7e 10 1a        cmp  qword ptr [rsi+0x10], 0x1a
0106c115  75 62                 jne  ...
```

The 26-byte body is parsed with `movbe` into these members:

| fcTL field | member offset |
|---|---:|
| sequence number | `+0xb8` |
| width | `+0xbc` |
| height | `+0xc0` |
| x_offset | `+0xc4` |
| y_offset | `+0xc8` |
| delay_num | `+0xcc` |
| delay_den | `+0xd0` |
| dispose_op | `+0xd4` |
| blend_op | `+0xd8` |

Raw field parse:

```
0106c239  49 8b 46 08           mov  rax, [r14+8]      ; chunk->data
0106c23d  8b b3 b8 00 00 00     mov  esi, [rbx+0xb8]   ; m_sequenceNumber
0106c243  0f 38 f0 10           movbe edx, [rax]       ; sequence
0106c247  48 89 d8              mov  rax, rbx
0106c24a  39 f2                 cmp  edx, esi
...
0106c25d  49 8b 56 08           mov  rdx, [r14+8]
0106c261  8b 52 04              mov  edx, [rdx+4]
0106c264  0f 38 f1 90 bc 00 00 00  movbe [rax+0xbc], edx ; m_width
0106c26c  49 8b 56 08           mov  rdx, [r14+8]
0106c270  8b 52 08              mov  edx, [rdx+8]
0106c273  0f 38 f1 90 c0 00 00 00  movbe [rax+0xc0], edx ; m_height
0106c27b  49 8b 56 08           mov  rdx, [r14+8]
0106c27f  8b 52 0c              mov  edx, [rdx+0xc]
0106c282  0f 38 f1 90 c4 00 00 00  movbe [rax+0xc4], edx ; m_xOffset
0106c28a  49 8b 56 08           mov  rdx, [r14+8]
0106c28e  8b 52 10              mov  edx, [rdx+0x10]
0106c291  0f 38 f1 90 c8 00 00 00  movbe [rax+0xc8], edx ; m_yOffset
```

The canvas dimensions come from the **main** stream
(`png_get_image_width/height`), not from the 1×1 sub-frame:

```
0106c2db  48 8b 40 78           mov  rax, [rax+0x78]   ; m_reader
0106c2df  4c 8b 38              mov  r15, [rax]        ; m_png
0106c2e2  4c 8b 60 08           mov  r12, [rax+8]      ; m_info
0106c2e6  4c 89 ff              mov  rdi, r15
0106c2e9  4c 89 e6              mov  rsi, r12
0106c2ec  e8 0f e0 a6 01        call 0x2ada300         ; png_get_image_width
0106c2f1  4c 89 ff              mov  rdi, r15
0106c2f4  4c 89 e6              mov  rsi, r12
0106c2f7  89 45 d4              mov  [rbp-0x2c], eax   ; canvas width
0106c2fa  e8 11 e0 a6 01        call 0x2ada310         ; png_get_image_height
```

The validation (RVA `0x106c2ff`..`0x106c462`) matches the source lines
645–649 exactly:

```
0106c2ff  8b b3 bc 00 00 00     mov  esi, [rbx+0xbc]   ; m_width
0106c305  48 89 d9              mov  rcx, rbx
0106c308  81 fe 40 42 0f 00     cmp  esi, 0xf4240      ; cMaxPNGSize = 1,000,000
0106c30e  77 22                 ja   error
0106c310  8b 91 c0 00 00 00     mov  edx, [rcx+0xc0]   ; m_height
0106c316  81 fa 40 42 0f 00     cmp  edx, 0xf4240
0106c31c  77 14                 ja   error
0106c31e  44 8b 81 c4 00 00 00  mov  r8d, [rcx+0xc4]   ; m_xOffset
0106c325  41 81 f8 40 42 0f 00  cmp  r8d, 0xf4240
0106c32c  0f 86 f3 00 00 00     jbe  0x106c425
0106c332  ...                   ; error path
0106c425  8b b9 c8 00 00 00     mov  edi, [rcx+0xc8]   ; m_yOffset
0106c42b  81 ff 40 42 0f 00     cmp  edi, 0xf4240
0106c431  0f 87 fb fe ff ff     ja   error
0106c437  41 01 f0              add  r8d, esi          ; x + w
0106c43a  44 3b 45 d4           cmp  r8d, [rbp-0x2c]   ; vs canvas width
0106c43e  0f 87 ee fe ff ff     ja   error
0106c444  01 d7                 add  edi, edx          ; y + h
0106c446  39 c7                 cmp  edi, eax           ; vs canvas height
0106c448  0f 87 e4 fe ff ff     ja   error
0106c44e  83 b9 d4 00 00 00 02  cmp  dword ptr [rcx+0xd4], 2 ; dispose
0106c455  0f 87 d7 fe ff ff     ja   error
0106c45b  83 b9 d8 00 00 00 02  cmp  dword ptr [rcx+0xd8], 2 ; blend
0106c462  0f 83 ca fe ff ff     jae  error
```

For `p572`'s 512×1 canvas and 1×1 frame: width 1 ≤ 1e6, height 1,
x 0 + 1 ≤ 512, y 0 + 1 ≤ 1, dispose 0 ≤ 2, blend 0 < 2 — **all pass**.
The sums are 32-bit but both operands are capped at 1,000,000, so the
sum cannot overflow; the later upstream `uint64_t` change is defensive,
not a fix for this value range.

After validation, `fcTL` calls `processingFinish()` at RVA `0x106c146`
to flush the previous frame. At this point `m_frameIsHidden` is still 1
(set by `acTL`), and `processingFinish`'s `frameComplete` early-returns:

```
0106ba7b  41 80 bc 24 9a 00 00 00 00  cmp byte ptr [r12+0x9a], 0  ; m_frameIsHidden
0106ba84  0f 85 0a 04 00 00     jne  0x106fe94                   ; return
0106ba8a  41 8b 84 24 84 00 00 00  mov  eax, [r12+0x84]         ; m_currentFrame
0106ba92  49 39 84 24 a0 00 00 00  cmp  [r12+0xa0], rax          ; frameCount
0106ba9a  0f 86 f4 03 00 00     jbe  return
```

So `m_currentFrame` stays **0**. `fcTL` then clears hidden and calls
`processingStart`:

```
0106c4f0  66 c7 81 99 00 00 00 01 00  mov word ptr [rcx+0x99], 1
                                    ; [0x99] m_frameInfo = 1
                                    ; [0x9a] m_frameIsHidden = 0
0106c4f9  4c 39 29              cmp  [rcx], r13
0106c4fc  75 2a                 jne  ...
0106c4fe  48 89 df              mov  rdi, rbx
0106c501  4c 89 f6              mov  rsi, r14
0106c504  e8 07 01 00 00        call 0x106c610              ; processingStart
```

### 2.4 `processingStart` — the sub-stream is IHDR = fcTL frame size

This is the key to the over-read. The sub-stream's IHDR width/height are
copied from the `fcTL` body (`chunk->data + 4`), **not** from the canvas:

```
0106c6ce  49 8b 46 08           mov  rax, [r14+8]        ; chunk->data
0106c6d2  48 8d 3d 0f 38 2f 02  lea  rdi, [rip+0x22f380f] ; "IHDR" data
0106c6d9  4c 8d bb dc 00 00 00  lea  r15, [rbx+0xdc]      ; m_dataIHDR
0106c6e0  48 8b 40 04           mov  rax, [rax+4]        ; fcTL width,height
0106c6e4  48 89 83 e4 00 00 00  mov  [rbx+0xe4], rax       ; m_dataIHDR+8 = w,h
```

`m_dataIHDR[16..20]` (bit depth / colour type / compression / filter /
interlace) was filled by `headerAvailable` from the **main** IHDR, so the
sub-stream is 1×1 with the main image's colour format. That is why the
sub-stream's libpng row buffer holds exactly `frameW * channels` bytes,
while `rowAvailable` still uses the canvas width.

### 2.5 `fdAT` — feeds the 1×1 stream

`fdAT` handler at RVA `0x106c179`:

```
0106c179  81 3e 66 64 41 54     cmp  dword ptr [rsi], 0x54416466  ; "fdAT"
0106c17f  74 0f                 je   0x106c190
...
0106c190  48 83 7e 10 04        cmp  qword ptr [rsi+0x10], 4
0106c195  72 ea                 jb   return
0106c197  80 bf 99 00 00 00 00  cmp  byte ptr [rdi+0x99], 0     ; m_frameInfo
0106c19e  74 e1                 je   return
0106c1a0  80 bf 98 00 00 00 00  cmp  byte ptr [rdi+0x98], 0     ; m_isAnimated
0106c1a7  74 d8                 je   return
0106c1a9  48 8b 46 08           mov  rax, [rsi+8]               ; chunk->data
0106c1ad  8b 8f b8 00 00 00     mov  ecx, [rdi+0xb8]            ; m_sequenceNumber
0106c1b3  0f 38 f0 00           movbe eax, [rax]                ; sequence
0106c1b7  39 c8                 cmp  eax, ecx
...
```

The source converts `fdAT` to `IDAT` (`png_save_uint_32(chunk->data,
chunk->size-4)`, `memcpy(chunk->data,"IDAT",4)`, `png_process_data`)
and the `QUIET_USE` CRC policy ignores the fake CRC. The 1×1 RGBA/RGB
row is then delivered to `rowAvailable`.

### 2.6 `rowAvailable` — the actual over-read

`rowAvailable` is the free `PNGAPI` wrapper at RVA `0x106cc30`; it gets
`this` via `png_get_progressive_ptr` (RVA `0x106cc55` →
`0x2ada500`) and the member body is inlined after it.

```
0106ccf1  49 8b 46 78           mov  rax, [r14+0x78]   ; m_reader
0106ccf5  0f b6 50 19           movzx edx, byte [rax+0x19] ; m_hasAlpha
0106ccf9  4c 8b 68 20           mov  r13, [rax+0x20]   ; m_interlaceBuffer
0106ccfd  4d 85 ed              test r13, r13
0106cd00  0f 84 36 02 00 00     je   0x106cf3c        ; null -> row = rowBuffer
```

For `p572`'s non-interlaced sub-frame, `m_interlaceBuffer` is null
(`m_currentFrame == 0`, no Adam7). The null path is:

```
0106cf3c  4d 89 e5              mov  r13, r12           ; row = rowBuffer
0106cf3f  eb 56                 jmp  0x106cf97
...
0106cf97  49 8b 06              mov  rax, [r14]         ; vtable
0106cf9a  48 29 c3              sub  rbx, rax
0106cf9d  48 c1 cb 08           ror  rbx, 8
0106cfa1  48 83 fb 06           cmp  rbx, 6             ; CFI check
0106cfa5  0f 87 07 05 00 00     ja   fault
0106cfab  48 8b 4d 90           mov  rcx, [rbp-0x70]    ; &frame buffer
0106cfaf  4c 89 f7              mov  rdi, r14
0106cfb2  41 89 d4              mov  r12d, edx          ; hasAlpha
0106cfb5  48 8b 49 08           mov  rcx, [rcx+8]       ; backingStore
0106cfb9  44 0f af 79 10        imul r15d, [rcx+0x10]   ; rowIndex * backingStore.width
0106cfbe  48 8b 59 08           mov  rbx, [rcx+8]       ; pixel data
0106cfc2  4d 63 ff              movsxd r15, r15d
0106cfc5  ff 50 28              call qword ptr [rax+0x28] ; isSizeAvailable()
0106cfc8  31 c9                 xor  ecx, ecx
0106cfca  84 c0                 test al, al
0106cfcc  74 04                 je   0x106cfd2
0106cfce  41 8b 4e 64           mov  ecx, [r14+0x64]    ; size().width() = CANVAS width
0106cfd2  4e 8d 0c bb           lea  r9, [rbx+r15*4]    ; destRow = pixelAt(0,rowIndex)
0106cfd6  45 84 e4              test r12b, r12b         ; hasAlpha?
0106cfd9  0f 84 c0 00 00 00     je   0x106d09f        ; no-alpha path
```

`[r14+0x64]` is the canvas width (see §2.2). There is **no clamp against
`png_get_image_width`** here. The fixed upstream code is exactly
`int width = std::min(size().width(), png_get_image_width(...))`.
The only `png_get_image_width` call sites in this module are
RVA `0x106c2ec` (fcTL validation) and RVA `0x106d5c9`
(headerAvailable); there is **no call inside `rowAvailable`**
(`0x106cc30`..`0x106d22e`).

#### 2.6.1 RGBA path (what `p572` actually uses) — lossy

`p572` uses IHDR colour type **6** (RGBA8), so `hasAlpha` is true and
the alpha loop runs:

```
0106d029  48 8b 45 90           mov  rax, [rbp-0x70]   ; &frame
0106d02d  43 0f b6 5c bd 03     movzx ebx, byte [r13+r15*4+3] ; a  (rowBuffer)
0106d033  43 0f b6 4c bd 01     movzx ecx, byte [r13+r15*4+1] ; g
0106d039  43 0f b6 54 bd 02     movzx edx, byte [r13+r15*4+2] ; b
0106d03f  48 8b 70 08           mov  rsi, [rax+8]      ; backingStore
0106d043  43 0f b6 44 bd 00     movzx eax, byte [r13+r15*4+0] ; r
0106d049  0f b6 76 28           movzx esi, byte [rsi+0x28] ; m_premultiplyAlpha
0106d04d  85 db                 test ebx, ebx
0106d04f  75 0a                 jne  ...
0106d051  bf 00 00 00 00        mov  edi, 0             ; a==0 -> transparent black
...
0106d05b  80 fb ff              cmp  bl, 0xff
0106d05e  74 96                 je   0x106cff6        ; a==255 -> straight
0106d060  40 84 f6              test sil, sil
0106d063  74 91                 je   0x106cff6        ; not premultiplied -> straight
...
0106d082  e8 d9 4d 35 01        call 0x23c5e60         ; premultipliedFlooring
...
0106d016  43 89 3c b9           mov  dword ptr [r9+r15*4], edi
0106d01a  49 ff c7              inc  r15
0106d020  45 39 fe              cmp  r14d, r15d        ; loop to width (canvas)
```

`ImageBackingStore::pixelValue` at source lines 223–234 confirms:
`if (m_premultiplyAlpha && !a) return 0; ... if (m_premultiplyAlpha &&
a < 255) result = premultipliedFlooring(result);`. So every RGBA pixel
with 0 < a < 255 is stored as `floor(rgb*a/255)`, and a == 0 is erased.
The original RGB is already gone at this point.

#### 2.6.2 RGB path (colour type 2) — lossless

If the APNG is RGB8 (colour type 2, no tRNS), `hasAlpha` is false and the
no-alpha branch runs:

```
0106cfd9  0f 84 c0 00 00 00     je   0x106d09f
0106d09f  85 c9                 test ecx, ecx
0106d0a1  0f 8e 65 01 00 00     jle  return
0106d0a7  31 c0                 xor  eax, eax
...
; scalar tail at 0x106d1b0:
0106d1b0  41 0f b6 55 00        movzx edx, byte ptr [r13]       ; r
0106d1b5  41 0f b6 75 01        movzx esi, byte ptr [r13+1]     ; g
0106d1ba  41 0f b6 7d 02        movzx edi, byte ptr [r13+2]     ; b
0106d1bf  49 83 c5 03           add  r13, 3                     ; pixel += 3
0106d1c3  c1 e2 10              shl  edx, 0x10
0106d1c6  c1 e6 08              shl  esi, 8
0106d1c9  09 d6                 or   esi, edx
0106d1cb  09 f7                 or   edi, esi
0106d1cd  81 cf 00 00 00 ff     or   edi, 0xff000000             ; FORCED opaque alpha
0106d1d3  41 89 3c 81           mov  dword ptr [r9+rax*4], edi  ; store straight RGB
0106d1d7  48 ff c0              inc  rax
0106d1da  39 c1                 cmp  ecx, eax
0106d1dc  75 d2                 jne  0x106d1b0
```

The vectorised main loop at RVA `0x106d0f4`..`0x106d18e` does the same
8 pixels at a time (reads 0x18 bytes of RGB, ORs `0xFF000000`, stores
0x20 bytes of ARGB). Because alpha is forced to 255 and the store is a
direct `*address = ...` (not `setPixel`), the RGB bytes are **exact**,
with no premultiplication. The canvas draw (alpha 255) and
`getImageData` (unpremultiply with a=255 is identity) preserve them
exactly.

Gamma note: the sub-stream is fed a synthesized `gAMA` of
`m_gamma` (default `45455`, `processingStart` `png_save_uint_32(datagAMA+8,
m_gamma)`), and `frameHeader` calls `png_set_gamma(2.2, 0.45455)`.
libpng's `png_gamma_threshold` compares `screen_gamma * file_gamma`
against 1.0; `2.2 * 0.45455 ≈ 1.0`, so the default transform is
suppressed. Do not add a real `gAMA` chunk to the probe or libpng will
apply a real gamma table and alter the bytes.

### 2.7 IEND / `frameComplete` — does not overwrite the leak

At IEND, `pngComplete` → `processingFinish` (RVA `0x106b9c0`) sends IEND
to the sub-stream, destroys it, and calls `frameComplete()`. For
`m_currentFrame == 0` the copy loop is skipped
(`if (m_currentFrame && interlaceBuffer)`), the buffer is marked
Complete, and `m_currentFrame` is incremented to 1. The over-read pixels
remain in `m_frameBufferCache[0]`.

### 2.8 `drawImage` / `getImageData`

- `ImageBackingStore::image()` (Cairo) wraps the **whole** backing store
  in a `CAIRO_FORMAT_ARGB32` surface of `size().width() × size().height()`
  (512×1), not cropped to `frameRect`:
  `Source/WebCore/platform/image-decoders/cairo/ImageBackingStoreCairo.cpp`.
- The frame rect is the full canvas because `initFrameBuffer` was never
  called for frame 0. So `drawImage(img, 0, 0)` covers all 512×1 pixels.
- The canvas `ImageBuffer` is allocated by
  `tryFastCalloc(1, 2048)` (Cairo ARGB32), i.e. zeroed at creation. It is
  **not** the source of the leak; it is simply overwritten.
- `getImageData` uses
  `buffer->getPixelBuffer({AlphaPremultiplication::Unpremultiplied,
  PixelFormat::RGBA8, ...})` (`CanvasRenderingContext2DBase.cpp` line
  2444). For the RGB variant every alpha is 255, so this is the identity
  on the RGB bytes.

Net for the 512×1 RGBA `p572` case: the canvas read is **in-bounds**
(2048 bytes) but contains the over-read bytes, premultiplied/quantised.
For the RGB variant the same read contains the over-read bytes exactly.

---

## 3. Answers to the five questions

### Q1. Does 14.00 validate the `fcTL` frame rectangle against the canvas?

**Yes.** `PNGImageDecoder::readChunks`, RVA `0x106c2ff`..`0x106c462`,
implements the source checks:

- `m_width > 1,000,000`, `m_height > 1,000,000`,
  `m_xOffset > 1,000,000`, `m_yOffset > 1,000,000` → fallback/error.
- `m_xOffset + m_width > canvasWidth` → error.
- `m_yOffset + m_height > canvasHeight` → error.
- `m_dispose > 2` → error.
- `m_blend > 1` (`>= 2`) → error.

The canvas width/height are the **main** IHDR values
(`png_get_image_width/height` at RVA `0x106c2ec` / `0x106c2fa`).
No 32-bit overflow is reachable because all four operands are capped at
1,000,000 before the sums. A frame **smaller** than the canvas is legal
and is accepted — per the APNG spec. That is exactly what `p572` uses
(1×1 in a 512×1 canvas). The bug is not a missing rect check; it is that
the row-write loop then uses the canvas width instead of the frame width.

### Q2. What does `drawImage` do; can the 511 px outside the frame contain uninitialised/stale data?

- The canvas backing store is `calloc`'d (zeroed) at creation.
- The image frame backing store is also `memset` 0 at creation and is
  **full canvas size** because `initialize(size(), ...)` uses `size()`.
- The `fcTL` 1×1 rect is **not** applied to frame 0: `initFrameBuffer` is
  only called when `m_currentFrame != 0`, so `frameRect` stays
  `(0,0,512,1)`.
- `ImageBackingStore::image()` returns a Cairo surface over the whole
  2048-byte buffer, so `drawImage` samples all 512 pixels.
- The 511 px outside the fcTL rect are **not** uninitialised canvas and
  **not** stale canvas. They are the heap bytes read past the 1-pixel
  libpng row, written into the frame buffer by `rowAvailable`, then drawn.

If the frame rect had been applied (the fixed behaviour), the 511 px
would remain the canvas's prior (zeroed) content and there would be no
leak. The regression test's comment says exactly this: "Every pixel the
frame does not cover keeps whatever the canvas already held ... Bytes
read from past the end of the frame's row are not."

### Q3. Is the `getImageData` read OOB; exact allocation size and memset

**No, the `getImageData` read is in-bounds.** For a 512×1 canvas:

- Canvas `ImageBuffer`: `tryFastCalloc(1, 512*4) = 2048` bytes, zeroed.
- `ImageFrame` backing store: `Vector<uint8_t>(512*4) = 2048` bytes,
  then `memset(pixels, 0, 2048)` at RVA `0x1062966`.
- `getImageData(0,0,512,1)` reads exactly 2048 bytes.

The **OOB is in native decoder code**: `rowAvailable` reads
`canvasWidth * channels` bytes from a libpng row buffer that holds
`frameWidth * channels` bytes. For the 1×1 sub-frame:

- RGBA8 (p572): valid row = 4 bytes; libpng `big_row_buf` for a 1×1
  RGBA8 sub-stream is `row_bytes + 48` with
  `row_bytes = PNG_ROWBYTES(32, 8) + 1 + 4 = 37`, i.e. **85 bytes**
  (libpng 1.6.51, `pngrutil.c`), row data at `big_row_buf+32`. The loop
  reads 2048 bytes = 4 valid + **49 bytes of in-allocation padding** +
  **1995 bytes past the allocation**.
- RGB8: `row_bytes = PNG_ROWBYTES(24, 8) + 1 + 3 = 28`, `big_row_buf`
  = **76 bytes**, row data at `+32`, valid 3 bytes. A 512×1 RGB read is
  1536 bytes = 3 valid + **41 in-allocation** + **1492 past**.

Those heap bytes are what `p572` sees. The `memset` is the only clearing;
it happens *before* the fdAT row write, so it does not mask the leak.

### Q4. Audit of `acTL`/`fcTL`/`fdAT`; stronger primitive; GIF/WebP

- **Rect/overflow:** present and effective for the reachable value range
  (§2.3). No frame-rect > canvas. No 32-bit overflow because operands are
  capped at 1,000,000 first.
- **`dispose`/`blend`:** `dispose <= 2`, `blend <= 1` are enforced.
  `initFrameBuffer`'s `clearRect(prevRect)` and `setFrameRect` operate on
  the clipped, validated rect; no OOB.
- **`acTL` frame count:** `!m_frameCount` and `> 0x7fffffff` rejected;
  otherwise `m_frameBufferCache.resize(m_frameCount)`. A huge
  `m_frameCount` (up to 2^31-1) is a memory-exhaustion/DoS vector, not a
  memory-corruption primitive. `Vector::resize` fails or OOMs.
- **`fdAT`:** size ≥ 4, `m_frameInfo && m_isAnimated`, sequence number
  match. The `png_save_uint_32(chunk->data, chunk->size-4)` /
  `memcpy(...,"IDAT",4)` / `png_process_data` sequence stays within the
  libpng-allocated `chunk->size` buffer. No extra length bug found.
- **Write primitive?** The over-read's destination is
  `buffer.backingStore()->pixelAt(0, rowIndex)` with
  `rowIndex < size().height()` and `x < size().width()`, so the write is
  inside the full-canvas frame buffer. **Read-only.**
- **LCMS `frameComplete` OOB write** (upstream 5b391e6,
  `cmsDoTransform(..., rect.maxX())`): this is a real write primitive on
  LCMS builds, but **this image does not appear to build LCMS**.
  `headerAvailable` (RVA `0x106d5a0`..`0x106da35`) has no
  `png_get_iCCP` / `cmsOpenProfileFromMem` / `cmsCreateTransform` calls;
  its call list is the plain libpng set (`png_get_IHDR`, `png_get_gAMA`,
  `png_set_expand`, `png_get_PLTE`, `png_get_tRNS`, `png_set_strip_16`,
  `png_set_gray_to_rgb`, `png_set_gamma`, `png_set_interlace_handling`,
  `png_read_update_info`). No LCMS strings (`cmsDoTransform`,
  `Little CMS`, `lcms2`, `iCCP` immediate) were found in the module.
  Treat the ICC write as **not present** unless a hardware/loader check
  proves otherwise.
- **GIF/WebP:** their sub-frame paths use the decoded frame rect, not
  the canvas row width. `GIFImageDecoder.cpp` computes
  `xEnd = min(xOffset + width, size().width())` and writes within
  `frameRect`; `WEBPImageDecoder.cpp` intersects the frame rect and
  asserts `decodedWidth == frameRect.width()`. No analogous
  canvas-width-vs-row-width over-read was found. APNG is the confirmed
  path.

### Q5. If real, what leaks, and is it useful for a WebContent addrof/heap leak?

**Real.** For the 512×1 RGBA `p572` file:

- Leaks ~2044 bytes of the WebKit process's native heap starting at
  `rowBuffer+4`: 49 bytes of uninitialised tail inside libpng's 85-byte
  `big_row_buf`, then ~1995 bytes of adjacent heap (libpng/zlib buffers,
  WTF allocations, whatever the allocator placed there). It is a heap
  *content* leak, not a targeted object address.
- **`p572`'s RGBA output is lossy.** The decoder stores premultiplied
  8-bit pixels; `getImageData` unpremultiplies. RGB is quantised by the
  alpha byte (`premul=floor(rgb*a/255)`, recover ≈ `premul*255/a`), and
  `a==0` pixels are erased. For PS5 64-bit pointers of the form
  `0x0000000aXXXXXXXX`, the high dword sits in a 4-byte group whose alpha
  is the pointer's top byte (0), so that group is zeroed; the low dword
  is recovered only approximately (error up to ~255/(2a), e.g. ±7 for
  a=0x12). Exact 64-bit pointer recovery is not reliable.
- `p572`'s analysis heuristics are also wrong for PS5: it assumes
  "all pointers fit in 32 bits (hi32=0)" and looks for `hi==0`, but PS5
  userland/heap pointers are `0x0000000a........` (hi32=0x0a), and kernel
  pointers are `0xffffffff........`. The `WIDE` bucket's "upper byte" is
  the alpha byte of the RGBA group, not the pointer's high byte.
- **RGB (colour type 2) makes the same bug exact.** The no-alpha branch
  forces `0xFF` alpha and stores the 3-byte groups verbatim, bypassing
  premultiplication. `getImageData` then returns the exact heap bytes
  (strip the inserted `0xFF` alpha bytes). This is a genuine exact heap
  OOB read and can be used for addrof if the heap is groomed so a pointer
  lands in the ~1.5 KB window after libpng's row buffer. It is still a
  read-only primitive; no write is obtained.

No validation check blocks the OOB. The only limiter on `p572`'s
usefulness is the RGBA premultiplied 8-bit representation; the RGB
variant removes it.

---

## 4. PROVEN vs INFERRED

**PROVEN (raw binary bytes + matching public source):**

- 14.00 contains the APNG `acTL`/`fcTL`/`fdAT` handler and the
  `rowAvailable` row write.
- `fcTL` geometry validation exists at RVA `0x106c2ff`..`0x106c462`
  and accepts 1×1 at (0,0) in a 512×1 canvas.
- `processingStart` builds the sub-stream IHDR from the `fcTL` width/height
  (RVA `0x106c6e0`/`0x106c6e4`), making the row buffer 1 pixel wide.
- `rowAvailable` uses `size().width()` = `[this+0x64]` (canvas width)
  for the write loop (RVA `0x106cfce`), with no `png_get_image_width`
  clamp and no such call anywhere in `rowAvailable`.
- The frame buffer is allocated at canvas size and `memset` 0
  (RVA `0x1062966`), and `frameRect` is full for frame 0.
- The RGBA alpha path premultiplies (call at RVA `0x106d082`); the RGB
  no-alpha path forces `0xFF` alpha and stores the 3-byte groups directly
  (RVA `0x106d1b0`..`0x106d1dd`).
- The upstream regression test (`apng-hidden-first-frame-narrow.html`,
  64×1 canvas, fcTL after IDAT) describes this exact construction and
  was fixed by commit 56c0a88 on 2026-09-01 on main/glib. The
  14.00 `7616.1.27.211.1` tag does not contain that fix; the binary
  matches the pre-fix code.

**INFERRED (source/derivation, not hardware-measured):**

- The exact heap contents in the over-read window depend on allocator
  placement at decode time; not deterministic across boots.
- The RGB variant's exactness is derived from the binary's no-alpha
  branch and the alpha=255 identity; it has not been run on 14.00.
- `p572`'s RGBA loss is derived from `AlphaOption::Premultiplied`
  (`ImageSource.h` default), `ImageBackingStore::pixelValue`, and
  `getPixelBuffer(Unpremultiplied)`. The binary confirms the premultiply
  branch; the exact per-byte error depends on the leaked alpha bytes.
- WebGL/`ImageBitmap` exact-readback availability on 14.00 is untested
  (and would still be limited by the premultiplied decode for RGBA;
  RGB is the better path).

---

## 5. Can `p572.html` work on 14.00?

**Yes, as a bug demonstrator / coarse leak; no, as a clean addrof.**

- The APNG structure is exactly the vulnerable one: `acTL` → `IDAT` →
  `fcTL` (1×1) → `fdAT`, 512×1 canvas. It passes every check and reaches
  the RVA `0x106cfce` width=512 loop.
- The canvas will contain nonzero, non-uniform heap bytes in pixels
  1..511 (unless the over-read region happens to be all zeros). The
  upstream regression test detects exactly this by checking that pixels
  1..63 are not all the same value.
- But the RGBA decode premultiplies, so the JS-visible bytes are not the
  raw heap bytes. The pointer-scan heuristics in `p572` (`hi32==0`,
  upper-byte buckets) are also wrong for PS5 addresses. Expect false
  positives/negatives if you interpret its `WCODE`/`WHEAP`/`W64` output
  as exact pointers.
- The probe does not touch the kernel or any exploit file; worst case is
  a WebContent crash/page reload from the over-read crossing an unmapped
  page.

The useful version is the **RGB** variant (§9): it makes the same
over-read exact and is the recommended hardware probe.

---

## 6. Why the upstream fix is the proof

WebKit bug **321753** (reported 2026-08-13, fixed 2026-09-01, commit
**56c0a88ac8c4b8b4a3da0bcd7a73d88c54420e07**, canonical
`commits.webkit.org/320270@main`) is titled
`[non-cocoa][fuzz] OOB read in APNG with hidden default image`.
The commit message and test comments state:

- "An APNG whose default image is hidden, and whose first animation frame
  is narrower than the canvas, must not decode more pixels than that
  frame's rows hold. Decoding the canvas width instead copies bytes from
  past the end of the row into the image, where a page can read them back
  out of a canvas."
- "A 64x1 canvas whose default image is not part of the animation, because
  its first fcTL follows the IDAT. The single animation frame is one
  pixel wide, so the rows of its own PNG stream hold one pixel while the
  canvas holds 64."
- "Every pixel the frame does not cover keeps whatever the canvas already
  held ... Bytes read from past the end of the frame's row are not."

The fix changes `rowAvailable` to
`int width = std::min(size().width(), png_get_image_width(...))` and
splits the canvas/frame row callbacks (`frameRowAvailable`, `frameEnd`),
so frame 0 is initialised like other frames and only the frame's own
row width is read.

The 14.00 binary matches the **pre-fix** tag source: no `std::min`, no
`frameRowAvailable`, and the frame-0 `frameRect` remains full. The
`WebKit-7616.1.27.211.1` tag is the Sony branch and does not contain the
2026-09 main/glib fix. This is not a hypothetical: the exact regression
test would fail on this binary.

---

## 7. Raw evidence summary (load-bearing bytes)

```
# fcTL validation, RVA 0x106c2ff..0x106c462 (file +0x4000)
8b b3 bc 00 00 00            mov  esi,[rbx+0xbc]        ; m_width
81 fe 40 42 0f 00            cmp  esi,0xf4240           ; 1,000,000
8b 91 c0 00 00 00            mov  edx,[rcx+0xc0]        ; m_height
81 fa 40 42 0f 00            cmp  edx,0xf4240
44 8b 81 c4 00 00 00         mov  r8d,[rcx+0xc4]        ; m_xOffset
41 81 f8 40 42 0f 00         cmp  r8d,0xf4240
8b b9 c8 00 00 00            mov  edi,[rcx+0xc8]        ; m_yOffset
81 ff 40 42 0f 00            cmp  edi,0xf4240
41 01 f0                     add  r8d,esi               ; x+w
44 3b 45 d4                  cmp  r8d,[rbp-0x2c]        ; canvas width
01 d7                        add  edi,edx               ; y+h
39 c7                        cmp  edi,eax               ; canvas height
83 b9 d4 00 00 00 02         cmp  dword [rcx+0xd4],2    ; dispose
83 b9 d8 00 00 00 02         cmp  dword [rcx+0xd8],2    ; blend

# processingStart: sub-IHDR w/h from fcTL, RVA 0x106c6ce
49 8b 46 08                  mov  rax,[r14+8]           ; chunk->data
48 8b 40 04                  mov  rax,[rax+4]           ; fcTL w,h
48 89 83 e4 00 00 00         mov  [rbx+0xe4],rax        ; m_dataIHDR+8

# rowAvailable: canvas width is the loop bound, RVA 0x106cfce
41 8b 4e 64                  mov  ecx,[r14+0x64]        ; size().width()
...
43 0f b6 5c bd 03            movzx ebx,[r13+r15*4+3]    ; RGBA alpha
0f b6 76 28                  movzx esi,[rsi+0x28]       ; m_premultiplyAlpha
e8 d9 4d 35 01               call 0x23c5e60             ; premultiply (RGBA)
43 89 3c b9                  mov  [r9+r15*4],edi
45 39 fe                     cmp  r14d,r15d             ; loop to width

# RGB no-alpha path, RVA 0x106d1b0
41 0f b6 55 00               movzx edx,[r13]            ; r
41 0f b6 75 01               movzx esi,[r13+1]          ; g
41 0f b6 7d 02               movzx edi,[r13+2]          ; b
49 83 c5 03                  add  r13,3
81 cf 00 00 00 ff            or   edi,0xff000000         ; opaque
41 89 3c 81                  mov  [r9+rax*4],edi

# ImageFrame zeroing, RVA 0x1062966
31 f6                        xor  esi,esi
48 c1 e2 02                  shl  rdx,2
e8 2d 9c a7 01               call memset
```

---

## 8. Does the leak need the userland chain?

No. The bug is reachable from ordinary image decoding in the WebContent
process. The probe can run as a normal page in the User's Guide (Blob
URL, same-origin, `originClean` true). It does not need the CSSFontFace
UAF, ROP, or any exploit file. The only reason the project has a
hardware harness at all is that the Guide is the convenient browser.

---

## 9. Minimal safe hardware probe proposal

Because a real OOB is found, here is one minimal, read-only probe. It is
deliberately the **RGB** variant, which is exact, and it is 64×1 (not
512×1) to keep the over-read small.

**Goal:** prove that the 1×1 `fcTL` frame's row decode walks the 64-pixel
canvas width and copies bytes from past the 1-pixel libpng row, and
recover those bytes exactly.

**Construction (adapt `p572`'s `buildAPNG`):**

- IHDR: width 64, height 1, **bit depth 8, colour type 2 (RGB)**, no
  tRNS, compression/filter/interlace 0.
- `acTL`: 1 frame, 0 plays.
- `IDAT`: `zlibStored(new Uint8Array(1 + 64*3))` (all zero).
- `fcTL`: sequence 0, width 1, height 1, x 0, y 0, delay 100/1000,
  dispose 0, blend 0.
- `fdAT`: sequence 1, `zlibStored(new Uint8Array(1 + 1*3))` with the one
  pixel set to RGB `(0xFF,0x00,0x00)`.
- `IEND`.
- Blob type `image/png`; `new Image()`; onload, create a 64×1 canvas,
  `ctx.drawImage(img,0,0)` (drawing is what triggers the decode), then
  `ctx.getImageData(0,0,64,1).data`.

**Recovery:**

- Output is RGBA (256 bytes). For each pixel k, the RGB bytes
  `data[4k], data[4k+1], data[4k+2]` are the exact source bytes
  (`pixel 0` = `ff 00 00`; pixels 1..63 = the over-read heap). The
  inserted `data[4k+3]` is always `0xFF` and is discarded.
- Concatenating the RGB triples gives 192 bytes; bytes 3..191 are the
  OOB region: ~41 bytes of libpng `big_row_buf` tail plus ~148 bytes of
  adjacent heap (1×1 RGB8 sub-stream, libpng 1.6.51).

**Success criteria:**

- Pixel 0 RGB = `ff0000` (proves the frame decoded).
- Pixels 1..63 are **not all** `000000` / all one value (proves the row
  was walked past the 1-pixel frame). The upstream regression test uses
  exactly this criterion.
- Report the 192 recovered bytes (hex) and a nonzero count. If the tail
  is all zero, retry with a slightly larger canvas (e.g. 256×1) or a
  different heap state; do not conclude "no leak" from one zero window.

**Optional exact-pointer extension (same page, no extra risk):** if
`canvas.getContext('webgl')` is available, upload the same decoded image
with `gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false)` and
`gl.texImage2D(..., img)`, then `gl.readPixels(0,0,64,1,gl.RGBA,
gl.UNSIGNED_BYTE, buf)`. For the RGB image, alpha is 255, so this should
also be exact and can cross-check the 2D path. If WebGL is unavailable,
skip it; the 2D RGB path is already exact.

**Safety:**

- 64×1 canvas → 192-byte row read, 189 bytes beyond the 3-byte row,
  ~148 bytes past the 76-byte `big_row_buf`. Small, within the heap arena.
- Read-only. No syscalls, no kernel pointers, no exploit chain. Worst
  case is a WebContent crash / page reload; the console is not at risk.
- Do not start with the 512×1 version. If 64 works, 256 or 512 can be
  tried to widen the leak window, but the crash risk grows with the
  over-read length.
- Serve it as a normal page (e.g. a new `document/.../probe_apng_rgb.html`
  selected in `index.html`) only after the operator approves; this audit
  did not create/modify any probe file.

**What this proves if it succeeds:** the 14.00 APNG hidden-default-frame
row write is a real, exact, JS-reachable heap OOB read. The next step
would be heap grooming: spray small native allocations containing a known
pointer into the same size class as libpng's `big_row_buf`
(76/80/96-byte class for RGB), decode the APNG, and look for the exact
pointer in the recovered bytes. That is a candidate WebContent
addrof/heap-address primitive, not a kernel primitive.

---

## 10. References

- Binary: `dump/libSceNKWebKit.sprx`, WebKit-7616.1.27.211.1.
  - libpng `1.6.51` string RVA `0x2f5b48a`.
  - APNG chunk strings RVA `0x301dcc0`.
- Public source:
  `https://raw.githubusercontent.com/WebKit/WebKit/WebKit-7616.1.27.211.1/Source/WebCore/platform/image-decoders/png/PNGImageDecoder.cpp`
  (rowAvailable lines 437–554; fcTL validation 645–652; fdAT 680–700;
  processingStart 883–914; processingFinish 916–933; initFrameBuffer
  766–824).
- `Source/WebCore/platform/graphics/ImageBackingStore.h`
  (`setSize`/`clear` 57–90, `setPixel` 139–143, `pixelValue` 223–234).
- `Source/WebCore/platform/image-decoders/cairo/ImageBackingStoreCairo.cpp`
  (`image()`: full-size `CAIRO_FORMAT_ARGB32` surface).
- `Source/WebCore/platform/graphics/cairo/ImageBufferCairoImageSurfaceBackend.cpp`
  (`tryFastCalloc` at line 88).
- `Source/WebCore/platform/graphics/ImageSource.h` line 50
  (default `AlphaOption::Premultiplied`).
- `Source/WebCore/html/canvas/CanvasRenderingContext2DBase.cpp`
  line 2444 (`getPixelBuffer(AlphaPremultiplication::Unpremultiplied)`).
- Upstream fix: WebKit bug 321753, commit
  `56c0a88ac8c4b8b4a3da0bcd7a73d88c54420e07`
  (`[non-cocoa][fuzz] OOB read in APNG with hidden default image`),
  layout tests `LayoutTests/fast/images/apng-hidden-first-frame-narrow.html`
  and `...offset.html`.
- Related stronger-write commit (LCMS-only, not this build):
  WebKit commit `5b391e6d3b` (`frameComplete` `cmsDoTransform(rect.maxX())`).

---

## 11. Bottom line for the next session

- **Do not re-audit whether the APNG frame OOB is real on 14.00; it is.**
  It is upstream bug 321753, present in the 14.00 binary.
- **Do not use `p572`'s RGBA output as an addrof.** It is premultiplied
  8-bit and its pointer heuristics assume the wrong PS5 pointer format.
- **Run the RGB (colour type 2) 64×1 probe if hardware is resumed.** It
  is the same bug, exact, safe, and chain-free. Success = pixel 0 red,
  pixels 1..63 non-uniform, and 192 exact bytes recovered.
- **No kernel primitive here.** This is a WebContent heap OOB read. Its
  value is a possible WebContent addrof/heap leak after heap grooming,
  not a step toward kernel R/W by itself.

---

## 12. Hardware result (2026-12-06, run 1522)

The staged RGB 64×1 probe ran in the Guide and succeeded:

```
GET /apng_result?p0=ff0000&nz=83&uniq=34&tail=...&full=...
```

- `P0=ff0000`: the 1×1 red frame decoded.
- `NZ=83`, `UNIQ=34`: the 189-byte tail is real, non-uniform heap data.
- Pointer-like 64-bit values in the 192-byte RGB result:

```
0x20: 0x0000000800005100
0x80: 0x0000000880b27820
0x88: 0x0000000880b27820   (same value twice)
0x90: 0x0000000806972398
0x98: 0x000000080689bcf0
```

The `0xafafafaf` runs are WebKit poison/fill. This is an exact, JS-visible
WebContent heap/module leak, no kernel pointer and no write. The next step is a
fresh-boot repeat for stability, then a known-pointer heap-grooming validation
in the libpng `big_row_buf` size class (76/80/96 bytes for RGB). The current
values are not yet a stable addrof.
