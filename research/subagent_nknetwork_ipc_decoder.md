# NKWebKit IPC decoder / framing audit — 14.00 (WebKit-7616.1.27.211.1)

Read-only static audit of `dump/libSceNKWebKit.sprx` (60,177,424 bytes, plain ELF/SPRX).
Scope: the generic `IPC::Decoder` / `ArgumentCoders` / framing layer, not the
already-audited handlers. No hardware, no console, no commit, no upload.

VA -> file (re-derived with `readelf -lW`, confirmed against the string/reloc LOAD):

| LOAD | VA range | file |
|---|---|---|
| 0 (E) | `0x0 .. 0x2adc66e` | `VA + 0x4000` |
| 1 (R) | `0x2ae0000 .. 0x3133d70` | `VA + 0x4000` |
| 2 (RW) | `0x3134000 .. 0x3354908` | `VA + 0x4000` |
| 3 (RW) | `0x3358000 .. 0x33690b0` | `VA + 0x4000` |
| 4 (string/reloc) | `0x33939f0 .. 0x3987bb0` | `VA - 0x24000` |

So the wire table `0x325f5b0` is file `0x32635b0`, the class-0x18 jump table
`0x3020a8c` is file `0x3060a8c`, and every code VA below is `file = VA + 0x4000`.
`[P]` = proven from bytes, `[I]` = inferred, `[H]` = hypothesis.

---

## 0. Verdict

**No renderer-reachable OOB write, UAF, or type confusion was found in the
framing or generic-decoder layer.** The receive path on this build is *harder*
than the public `WebKit-7616.1.27.211.1` tag: it contains several validation
checks that do not exist upstream (two bounds checks on the attachment/fd
indices, plus 0/1 validation of every boolean field), and every
malformed-metadata path ends in `ud2` (release trap) rather than an unchecked
access. The public source is therefore not a reliable bug oracle for this
binary; the binary must be read.

The only renderer-reachable defects in the whole layer are **DoS-only**:

1. an out-of-line-message `bodySize` that is larger than the shared-memory
   object actually sent is `mmap`'d and then `memcpy`'d blindly by
   `Decoder::create` → `SIGBUS` in the receiving peer (`[P]` instruction path,
   `[I]` the mapping semantics). Any message name; needs a raw `sendmsg`
   (the normal encoder always sets `bodySize == bufferSize`).
2. `attachmentCount == 0` together with the out-of-line flag, and a declared
   non-null attachment count greater than the number of SCM_RIGHTS fds actually
   sent, both hit `ud2` traps (`[P]`). Upstream 7616/main would do an OOB read
   of the empty `attachmentInfo` vector and an OOB read of `m_fileDescriptors`;
   both are closed here.

The `0xb1 RegisterInternalBlobURLOptionallyFileBacked` path decodes its two
`URL`s and two `String`s with the standard, fully bounds-checked decoders
(`0x584910`, `0x708410`). There is no length or ownership bug in the decode; the
only defect remains the already-reported missing path allow-list. Nothing here
touches the kernel.

---

## 1. Framing model as verified

### 1.1 Transport and the on-wire header

`readyReadHandler` + `processMessage` are compiled into **one** function at
`0x43ae60` (file `0x43ee60`); the whole module (all three processes) uses it.
The receive buffer is at `conn+0x128` (data) / `conn+0x134` (size/32-bit), the
SCM_RIGHTS fd vector at `conn+0x138` (data) / `conn+0x144` (size).

`MessageInfo` on the wire is **0x18 bytes** (`[P]`, `0x43b096 cmp eax,0x18`,
`0x43b0f0 lea rcx,[r13+rcx+0x18]`):

| off | field |
|---|---|
| +0x00 | `u64 bodySize` |
| +0x08 | `u64 attachmentCount` |
| +0x10 | `u8` flags: bit0 = `isBodyOutOfLine` (bits 1..7 zero) |
| +0x18 | `attachmentCount` × `AttachmentInfo` = **1 byte each** (0 = fd present, non-zero = null) |
| … | inline body, if any |

The body itself begins with the `IPC::Decoder` frame header
(`flags u8`, pad, `u16 messageName`, pad, `u64 destinationID`), which is what the
generated receivers read at `decoder+0x30 / +0x32 / +0x38`.

### 1.2 The checks in `processMessage` (all `[P]`)

```
43b090  8b 83 34 01 00 00          mov    eax,[rbx+0x134]     ; readBuffer.size()
43b096  83 f8 18                   cmp    eax,0x18
43b099  0f 82 b8 fe ff ff          jb     drop               ; need full MessageInfo
43b09f  4c 8b a3 28 01 00 00       mov    r12,[rbx+0x128]     ; buffer data
43b0a6  4d 8b 6c 24 08             mov    r13,[r12+8]         ; attachmentCount
43b0ab  49 81 fd fe 00 00 00       cmp    r13,0xfe
43b0b2  0f 87 9f fe ff ff          ja     drop                ; count <= 254
43b0b8  41 0f b6 4c 24 10          movzx  ecx,byte [r12+0x10] ; flags
43b0be  49 8b 14 24                mov    rdx,[r12]           ; bodySize
43b0c8  f6 c1 01                   test   cl,1
43b0cb  74 13                      je     43b0e0              ; inline
43b0cd  31 c9                      xor    ecx,ecx             ; OOL: size not part of frame
43b0cf  eb 1f                      jmp    43b0f0
43b0e0  48 89 d1                   mov    rcx,rdx
43b0e3  48 81 fa 00 10 00 00       cmp    rdx,0x1000
43b0ea  0f 87 67 fe ff ff          ja     drop                ; inline body <= 4096
43b0f0  49 8d 4c 0d 18             lea    rcx,[r13+rcx+0x18]  ; 0x18 + count + bodySize
43b0f5  89 c0                      mov    eax,eax             ; size, zero-extended
43b0fe  48 39 c1                   cmp    rcx,rax
43b101  0f 87 50 fe ff ff          ja     drop                ; frame fully present
```

`messageLength` is a 64-bit add of three bounded/32-bit values; there is **no
overflow** and no attacker-declared length beyond the actual `readBuffer`:

* `attachmentCount <= 254` (`0xfe`, unsigned `ja`),
* inline `bodySize <= 0x1000`,
* `messageLength <= 0x18 + 0xfe + 0x1000`.

The `AttachmentInfo` copy is `memcpy(dst, r12+0x18, attachmentCount)` at
`0x43b12f..0x43b138`, inside `messageLength`, so in-bounds.

### 1.3 Attachment / fd assignment — the two hardened checks

Source (7616 **and** current main) does:

```cpp
int fd = !attachmentInfo[i].isNull() ? m_fileDescriptors[fdIndex++] : -1;
```

with **no** bounds check on `fdIndex`. The PS5 binary does:

```
43b3e1  43 80 3c 26 00             cmp    byte [r14+r12],0    ; isNull false -> has fd
43b3e6  bb ff ff ff ff             mov    ebx,-1
43b3eb  75 31                      jne    43b41e
43b3ed  48 8b 8d f8 fe ff ff       mov    rcx,[rbp-0x108]     ; conn
43b3f4  48 8b bd d8 fe ff ff       mov    rdi,[rbp-0x128]     ; fdIndex
43b3fb  8b b1 44 01 00 00          mov    esi,[rcx+0x144]     ; m_fileDescriptors.size()
43b401  48 39 f7                   cmp    rdi,rsi
43b404  0f 83 3c 06 00 00          jae    43ba46  -> cc 0f 0b (ud2)
43b40a  48 8b 89 38 01 00 00       mov    rcx,[rcx+0x138]     ; data
43b411  8b 1c b9                   mov    ebx,[rcx+rdi*4]     ; fd = data[fdIndex]
```

This closes the upstream "declare more non-null attachments than fds sent →
OOB read of the fd vector" bug: it now traps.

The out-of-line slot index is the number of non-null attachments minus one;
it is also bounds-checked, and so is the `attachmentCount == 0 + OOL` case that
upstream reads out of bounds at `attachmentInfo[0]`:

```
43b4a2  4c 39 ea                   cmp    rdx,r13             ; nonNullCount vs count
43b4a5  0f 83 9e 05 00 00          jae    43ba49  -> ud2      ; count==0+OOL lands here
43b4c0  48 8b 85 e0 fe ff ff       mov    rax,[rbp-0x120]     ; bodySize
43b4c7  48 8b 95 c8 fe ff ff       mov    rdx,[rbp-0x138]     ; nonNullCount
43b4d2  48 8d 42 ff                lea    rax,[rdx-1]
43b4d6  8b 8b 44 01 00 00          mov    ecx,[rbx+0x144]     ; fds size
43b4dc  48 39 c8                   cmp    rax,rcx
43b4df  0f 83 67 05 00 00          jae    43ba4c  -> ud2
43b4f7  8b 44 90 fc                mov    eax,[rax+rdx*4-4]   ; fds[nonNullCount-1]
43b500  e8 db 0f 00 00             call   43c4e0              ; SharedMemory::map
```

`0x43ba40..0x43ba53` is a run of `cc 0f 0b` (`int3; ud2`): every rejection is a
trap, i.e. a deterministic `SIGILL` in the **receiving** process, not memory
corruption.

### 1.4 Out-of-line body: the one real defect

`SharedMemory::map` (`0x43c4e0`, file `0x4404e0`) does **no** `fstat` and no
size comparison:

```
43c4ee  48 8b 76 08                mov    rsi,[rsi+8]         ; handle.size = bodySize
43c4f2  8d 54 12 01                lea    edx,[rdx+rdx+1]     ; prot 0 -> PROT_READ
43c4f6  b9 01 00 00 00             mov    ecx,1               ; MAP_SHARED
43c4fb  31 ff                      xor    edi,edi             ; addr NULL
43c506  45 8b 06                   mov    r8d,[r14]           ; fd
43c509  e8 62 fe 69 02             call   0x2adc370           ; mmap(size=bodySize)
```

Then `Decoder::create` (`0x710810`, file `0x714810`) allocates a private copy of
exactly `bodySize` bytes and `memcpy`s it from that mapping:

```
71083e  49 89 f6                   mov    r14,rsi             ; src = body pointer
710845  48 89 d6                   mov    rsi,rdx             ; size = bodySize
71084b  e8 10 4d aa ff             call   1b5560              ; allocate(out, bodySize)
71085d  4c 89 ef                   mov    rdi,r13             ; dst = private copy
710860  4c 89 f6                   mov    rsi,r14             ; src = mapping
710863  4c 89 e2                   mov    rdx,r12             ; n = bodySize
71086a  e8 11 bd 3c 02             call   0x2adc580           ; memcpy
```

If the attacker sends an SCM_RIGHTS object shorter than the declared `bodySize`,
`mmap` still succeeds (POSIX allows mapping beyond EOF) and the `memcpy` reads
past the last page of the object → `SIGBUS`. If `bodySize` is huge, `mmap`
and/or the allocation fail cleanly (`0x7109e7`). No write, no OOB in either
process's *address space* other than the read.

Reachability: the in-module encoder cannot produce the mismatch
(`UnixMessage` sets `bodySize = encoder.bufferSize()`), so this needs a raw
`sendmsg` from the renderer. `sendmsg` is imported (`libkernel_web` stub 28) and
the renderer already has arbitrary call control, so it is reachable with the
existing primitives — but it is a **peer-crash oracle**, not a primitive.

### 1.5 Decoder object / buffer ownership (`[P]`)

`0x710810` builds a 0x48-byte `Decoder`:

| off | field |
|---|---|
| +0x00 | private buffer copy |
| +0x08 | position |
| +0x10 | end = copy + bodySize |
| +0x18 | buffer-deallocator callable (vptr + captured ptr; `malloc(0x10)` at `0x71086f`) |
| +0x20/+0x28/+0x2c | `Vector<Attachment>` data/size/capacity |
| +0x30 | `OptionSet<MessageFlags>` (masked `& 0xf`) |
| +0x32 | `u16 messageName` |
| +0x38 | `u64 destinationID` |
| +0x40 | `isAllowedWhenWaitingForSyncReplyOverride` (0) |

`~Decoder` (`0x710a70`) invokes the deallocator with `(buffer, end-buffer)` at
`0x710a9a..0x710aa4` and then closes every fd in `m_attachments`
(`0x710aaa..0x710ae8`). Because the body is **copied**, a `std::span` /
`DataReference` decoded from a message points into the private copy, which is
freed when the dispatch returns. That is the only lifetime hazard in the layer,
and it requires a handler to *store* the span — see §6.

---

## 2. Dispatch model (message-ID "type confusion" is structurally impossible)

* `Decoder::create` rejects `messageName > 0x9c2`:
  `0x710976 movzx edx,[rdx]; 0x710979 cmp dx,0x9c2; 0x71097e ja invalid`.
  It also requires the body pointer 8-byte aligned
  (`0x7108e9 test al,7; jne invalid`) and masks the flags byte `& 0xf`.
* Dispatch selects the receiver **class from the wire record of the name**
  (`0x325f5b0 + name*16`, byte `+8`), not from the body:
  `0x70d8d8 movzx eax,word [r15+0x32]` … `0x70d8ec shl eax,4` …
  `0x70d8f6 cmp byte [rax+rcx+8],0xa3` (reply class). A message can therefore
  never be handled by a different class than its name says.
* `isSyncMessage(name) == name >= 0x905`
  (`0x70d84f cmp word [r15+0x32],0x905; 0x70d856 jb async`). The record's sync
  bit is irrelevant to this decision. Async → `[client vtable+0x10]`
  (`0x70dac6`); sync → `[client vtable+0x18]` (`0x70db0e`).
* After the handler, the decoder validity byte is re-checked
  (`0x70dbeb cmp qword [rax+8],0`) and the client's invalid-message hook is
  called (`0x70dc59 call [rax+0x28]`), which in the network process sends
  `NetworkProcessProxy::TerminateWebProcess` — i.e. a body that fails a decode
  kills **the sender**, not the peer.
* The two dispatchers do unsigned bounds checks with no off-by-one:
  class 0x18 `0x4c3974 add eax,-0x95; cmp eax,0x33; ja default`
  (0x95..0xc8); WebPageProxy `0x508805 lea ecx,[rax-0x52a]; cmp ecx,0x91; ja`
  then `0x508851 add eax,-0x527; cmp eax,0x8b; ja`.
* `WrappedAsyncMessageForTesting` (0x9c2, class 0xa2) is present in the table
  but **has no in-module handler and no `unwrapForTesting` call site**: the only
  `Decoder::create` callers are `processMessage` (`0x43b55a`), a
  destructor/helper (`0x44106d`), `createReply` (`0x710c78`) and the WebContent
  `WebPage_LoadRequestWaitingForProcessLaunch` decoder (`0x7c2555`). There is no
  nested re-dispatch reachable from the renderer.

---

## 3. Generic decoders audited

### 3.1 `String` (`0x708410`, file `0x70c410`) — safe `[P]`

```
70847c  8b 12                      mov    edx,[rdx]           ; u32 length -> u64
708484  4c 39 d2                   cmp    rdx,0xffffffff      ; null-String sentinel
708487  74 36                      je     return null String
7084cb  45 0f b6 09                movzx  r9d,byte [r9]       ; is8bit
7084cf  41 80 f9 02                cmp    r9b,2
7084d3  73 dd                      jae    fail               ; bool validated
7084da  48 29 cf                   sub    rdi,rcx             ; end - data
7084dd  48 39 d7                   cmp    rdi,rdx
7084e0  0f 82 89 00 00 00          jb     fail               ; remaining >= length
7084e6  4c 8d 04 11                lea    r8,[rcx+rdx]        ; new position
708506  4c 8d 0c 12                lea    r9,[rdx+rdx]        ; 2*length, 64-bit
70851c  4c 39 cf                   cmp    rdi,r9
70851f  40 0f 92 c7                setb   dil                ; remaining >= 2*length
```

No integer overflow (`length` zero-extended; `2*length` is a 64-bit `lea`), and
the allocation is at most the frame size. The `0xffffffff` value is a null
sentinel, not a huge length.

### 3.2 `Vector<T>` (`ArgumentCoder`) — count is bounded before use `[P]`

Both paths of the 7616 coder are present:

* non-arithmetic `T`: `size < 0x100000/sizeof(T)` then reserve + per-element
  decode. Proven at the class-0x18 blob handler `0x4c72d0`:
  `0x4c738b cmp r14,0x4000; 0x4c7392 jae fail` for `sizeof(BlobPart)=0x40`
  (1 MiB / 0x40 = 0x4000), then `malloc(count<<6)`.
* the largest decoder reachable from the renderer,
  `NetworkResourceLoadParameters` (`0x578dc0`), contains exactly **one** malloc
  in its 0x2c20 bytes: `0x579c22 cmp rbx,0x20000; 0x579c29 jae fail` then
  `0x579c38 lea rdi,[rbx*8]; 0x579c47 call malloc` — again `1 MiB/8`.
* arithmetic `T` uses `Decoder::decodeSpan<T>`, which is bounds-checked (§3.3).

No decoder reserves from an unbounded count.

### 3.3 `decodeSpan<T>` / `DataReference` / `ArrayReference` — safe `[P]`

The 7616 `Decoder::decodeSpan` shape is reproduced wherever spans are decoded:
`size > SIZE_MAX/sizeof(T)` check, then
`alignedBufferIsLargeEnoughToContain(aligned, base, end, size*sizeof(T))`, then
`pos = aligned + size*sizeof(T)`. The `ArrayReferenceTuple` variant uses a
`CheckedSize` multiply with an explicit `hasOverflowed()` test. `DataReference`
is `std::span<const uint8_t>`; decoding it never allocates and never copies —
the lifetime note in §1.5 applies.

### 3.4 `BlobPart` data — bounds-checked and **copied** `[P]`

`0x721b80` (file `0x725b80`), the element decoder used by
`RegisterInternalBlobURL` (0xaf):

```
721be0  0f b6 3f                   movzx  edi,byte [rdi]      ; part type
721be3  40 80 ff 02                cmp    dil,2
721be7  0f 83 30 01 00 00          jae    fail               ; validated
721c51  ...align 8, read u64 size (r15)...
721cd1  4c 39 f9                   cmp    rcx,r15             ; remaining >= size
721ce1  4b 8d 0c 3e                lea    rcx,[r14+r15]       ; new position
721cf5  4c 89 f8                   mov    rax,r15
721cf8  48 c1 e8 20                shr    rax,0x20
721cfc  0f 85 bd 01 00 00          jne    fail               ; size < 2^32
721d05  e8 66 41 c0 ff             call   0x325e70            ; malloc(size)
721d16  e8 65 a8 3b 02             call   0x2adc580           ; memcpy(copy, data, size)
```

So blob data is a private `Vector<uint8_t>`, not a view — no UAF, no
amplification beyond the frame.

### 3.5 `HashMap` / `HashSet` / `std::optional` / enum / bool — safe `[P]`

* `HashMap`/`HashSet`: `unsigned` count, per-entry key+value decode, and
  `isValidKey`/`isValidValue` before `add`; no reserve from the count, so a huge
  count just fails when the body runs out.
* `bool` is validated to `< 2` (`0x7084cf`, `0x4c3d34 cmp al,2; jae`) — again a
  hardening the public tag does not have.
* `std::optional<T>` reads a bool then T; `ObjectIdentifier`/`MonotonicTime`
  are fixed-size aligned reads; ids are range-checked where it matters
  (`0x4ce78c lea rcx,[rax-1]; cmp rcx,-2; jae` → nonzero, not all-ones).
* `SharedMemory::Handle` fd decode pops from the message's SCM_RIGHTS array and
  sets the slot to −1 (`0x710d2e..0x710d89`, prior report, re-checked).

---

## 4. Ranked candidates

| # | VA | class / id | unchecked value | effect | reachability | conf |
|---|---|---|---|---|---|---|
| 1 | `0x43c4ee`→`0x71086a` | any (pre-dispatch) | OOL `bodySize` vs real SCM_RIGHTS object size | `SIGBUS` in `NKNetworkProcess`/`NKUIProcess` (peer DoS) | raw `sendmsg` from renderer (encoder cannot produce it) | `[P]` path / `[I]` effect |
| 2 | `0x43b2e4`→`0x43b4a2` | any | `attachmentCount==0` with OOL bit | `ud2` trap in peer (DoS); upstream reads `attachmentInfo[0]` OOB | raw frame, 0x19 bytes | `[P]` |
| 3 | `0x43b401` | any | non-null `AttachmentInfo` count > fds sent | `ud2` trap in peer (DoS); upstream OOB-reads the fd vector | raw frame | `[P]` |
| 4 | `0x4c7c60` | `0x18`/`0xb1` | `fileBackedPath` (no allow-list) | arbitrary file read in network process | full encoder | already reported; decode itself is clean |

No candidate in this table is an OOB write, UAF, or type confusion. Items 1–3
kill a peer process and nothing else.

---

## 5. Best safe oracle (if a peer-crash primitive is wanted)

Classic out-of-line-body probe, no device, no kernel, network process only:

```
wire frame (raw sendmsg, one SCM_RIGHTS fd = shm_open/ftruncate(0x1000) object):
  +0x00  u64 bodySize        = 0x2000      (declared, > real object)
  +0x08  u64 attachmentCount = 1
  +0x10  u8  flags           = 0x01        (isBodyOutOfLine)
  +0x18  1 byte AttachmentInfo = 0x00      (fd present)
  body: none (OOL)
  cmsg: SCM_RIGHTS of a 0x1000-byte shared-memory/memfd object
```

Expected positive signal: the receiving peer dies with `SIGBUS`/`SIGILL`; the
renderer side survives. A second run with `bodySize == 0x1000` must be clean.
This proves the peer is using this `Connection` implementation and that the
renderer's raw-frame path is accepted. It is a DoS oracle only.

---

## 6. Ruled out (explicit)

| area | verdict | evidence |
|---|---|---|
| frame header / body length arithmetic | **safe** — 64-bit, three bounded terms, `<= readBuffer.size()` | `0x43b090..0x43b101` |
| `attachmentCount` trust | **safe** — `<= 0xfe`, unsigned | `0x43b0ab` |
| inline body size | **safe** — `<= 0x1000` | `0x43b0e3` |
| fd index vs `m_fileDescriptors` | **safe (hardened)** — `ud2` on mismatch (upstream lacked this) | `0x43b401` |
| OOL slot index / count==0 | **safe (hardened)** — `ud2` (upstream `attachmentInfo[0]` OOB) | `0x43b4a2`, `0x43b4dc` |
| `String` | **safe** — exact `length`/`2*length` bound, null sentinel, bool validated | `0x70847c..0x70854c` |
| `Vector<T>` | **safe** — count `< 1 MiB/sizeof(T)` or per-element decode | `0x4c738b`, `0x579c22` |
| `BlobPart` data | **safe** — `size<2^32`, `remaining>=size`, malloc+**memcpy** | `0x721cd1..0x721d16` |
| `decodeSpan` / `DataReference` | **safe** — overflow check + aligned bounds; view only | 7616 shape reproduced |
| `HashMap`/`HashSet` | **safe** — per-entry + `isValidKey`; no count-driven reserve | ArgumentCoders shape; bool `cmp <2` |
| attachment/`SharedMemory::Handle` fd | **safe** — popped from SCM_RIGHTS, slot set −1 | `0x710d2e..0x710d89` |
| `Decoder` outlives buffer | **no** — private copy, freed in `~Decoder` after dispatch | `0x71086a`, `0x710a9a` |
| handler stores a span (`DataReference` UAF) | **not found** | the only web→peer data decoders (`BlobPart`, `NetworkResourceLoadParameters` body) copy; no class-0x18/0x8a handler in the audited set stores a decoder view |
| type confusion by message ID | **impossible** — class comes from the name's wire record; dispatchers unsigned-checked | `0x70d8ec..0x70d8f6`, `0x4c3974`, `0x508805` |
| nested re-dispatch (`WrappedAsyncMessageForTesting`) | **dead** — no handler, no `unwrapForTesting` call site | wire record 0x9c2; four `Decoder::create` callers |

---

## 7. `0xb1` note (string/path only; disclosure already reported)

`0x4c7c60` (file `0x4cbc60`) decodes `URL, URL, String, String` with the standard
helpers and checks every success byte:

```
4c7c93 call 0x584910   ; URL
4c7c98 cmp  byte [rbp-0x88],0 ; je fail
4c7cac call 0x584910   ; URL
4c7cb1 cmp  byte [rbp-0x58],0 ; je fail
4c7cc2 call 0x708410   ; String  (fileBackedPath)
4c7cc7 cmp  byte [rbp-0x48],0 ; je fail
4c7cd8 call 0x708410   ; String  (contentType)
4c7cdd cmp  byte [rbp-0x38],0 ; je fail
4c7e46 call 0x406680   ; thunk -> 0x5d9c10 (NetworkProcess blob-registry entry)
```

`0x5d9c10` enforces `!url.isEmpty() && !srcURL.isEmpty() && !fileBackedPath.isEmpty()`
(`0x5d9c3e/0x5d9c57/0x5d9c70 cmp dword [impl+4],0`) and wraps the path in a
refcounted `BlobDataFileReferenceWithSandboxExtension`. The path reaches the
network process's `open` as a NUL-terminated `String` conversion; the decoder
proves the byte range is present and the string is copied/refcounted. **No
length or ownership bug in the decode layer.** The only defect is the absent
allow-list/extension (prior report), i.e. a jail-bounded read primitive.

---

## 8. Single next step

**Do not spend a console boot on this layer.** If one boot is available, spend
it on the §5 OOL probe purely to bank a deterministic peer-crash primitive and
confirm the raw-frame path; otherwise the static lane is closed.

The only remaining static work with any chance of a memory-safety find is
outside the generic decoder: the ~5 `ArgumentCoder<std::span<const
uint8_t>>`/`DataReference` call sites inside class 0x8a (`WebPageProxy`) that
were not individually opened here, looking for one that stores the span past
dispatch (the decoder's copy makes that a UAF). That is a bounded, mechanical
search; the renderer→network direction is clean because every data-carrying
decoder found (`BlobPart`, `NetworkResourceLoadParameters` body) copies.
