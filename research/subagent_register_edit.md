# `0x58d WebPageProxy_RegisterEditCommandForUndo` — malformed body, proxy lifetime, and verdict (PS5 14.00)

Read-only static audit of `dump/libSceNKWebKit.sprx` (PS5 14.00 WebKit). No hardware
was used for this report. Hardware observations are those supplied by the parent
session (run 1492: native encoder, commandID `0x1122334455667788`, label `"ping"`,
`send=0`, `Sstar=0`, VERDICT 170/171).

Conventions (same as the prior audits):

* module-relative RVA; runtime = `base + RVA`, `base = targets.ap - 0x3145ab0`;
* **`file offset = RVA + 0x4000`** for the text/rodata/RW LOAD segments used here
  (`LOAD` 0x4000/0, 0x2ae4000/0x2ae0000, 0x3138000/0x3134000);
* `[P]` = proven from bytes/disassembly below, `[I]` = inferred with the reason stated;
* the raw vtable slots in `.data.rel.ro` are **zero in the file**; the static data
  below is rebuilt from `DT_RELA` at **file 0x3457080** (`R_X86_64_RELATIVE`,
  type 8). Example: `r_offset 0x318d7e8 -> addend 0x1750`.

Prior context used, not re-derived: `research/subagent_async_send_gate.md`
(0x58d is the only async `AllowedWhenWaitingForSyncReply` WebPageProxy message),
`research/subagent_ipc_sender.md` (Encoder/MessageSender/0x70b210 semantics).

---

## 0. TL;DR / answers

1. **The body is fully bounds-checked.** The handler `0x512900` decodes an
   aligned u64 `commandID` with `base <= pos` and `end-pos >= 8` checks, then
   `0x708410` decodes the `WTF::String` with an exact `length <= end-pos` check
   (and `2*length <= end-pos` for 16-bit). A declared length larger than the
   actual frame is rejected; it cannot cause an OOB read. **[P]**

2. **`0xffffffff` is not a huge length — it is the null-`String` sentinel.**
   `0x708410` consumes only the 4-byte length and returns a null `String`
   successfully. **[P]**

3. **No over-allocation amplification and no integer overflow.** The 8-bit
   allocation is `length` bytes and the 16-bit allocation is `2*length` bytes,
   both after `length` (resp. `2*length`) has been checked against the 64-bit
   remaining frame size. The allocation is at most the frame size. **[P]**

4. **The label is not copied into `WebEditCommandProxy` as bytes.** It is a
   refcounted `StringImpl*`: the ctor stores it at `+0x18` and does
   `add dword [impl], 2`. The only length arithmetic is in the decoder. **[P]**

5. **The UIProcess-side `PageClient::registerEditCommand` virtual on 14.00 is a
   no-op `ret`.** `WebPageProxy::registerEditCommand` (`0x78b650`) CFI-checks
   the PageClient vtable to `0x318d6c8`, then calls `[vtbl+0x120]`. The RELA
   entry for `0x318d6c8+0x120` is `0x1750`, and `0x1750` is `c3` (`ret`).
   The same slot pattern applies to `+0x128` (`ret`), `+0x130`
   (`xor eax,eax; ret`; a sibling PageClient virtual in the undo/redo family),
   and `+0x138` (`ret`). Therefore the call does not move the `Ref`, the caller
   decrefs it, and the proxy is freed immediately. **[P]**
   Consequence: the hardware "app-side PageClient effect" is not supported by
   the static image; the page hang is most plausibly the pre-existing UIProcess
   sync wait, not this handler. **[I]**

6. **No UIProcess commandID map, no UAF/double-free/type confusion from IDs.**
   The page keeps a `HashSet` (or pointer-keyed hash table) of live
   `WebEditCommandProxy*` at `page+0x160`; insert (ctor, `0x78c710`) and remove
   (dtor, `0x78c880`) are keyed by the **proxy pointer**, never by commandID.
   Duplicate or attacker-chosen IDs create distinct transients. **[P]**

7. **The only side effect is a possible `0x5e8 WebPage_DidRemoveEditCommand`
   back to the WebContent**, sent by the proxy dtor when `page+0x240 != 0` and
   `page+0x241 == 0`. It carries the attacker-chosen commandID and is handled
   by a safe `HashMap<WebUndoStepID,...>::remove` in the WebContent
   (`0x90dba0`); an unknown key is a no-op. This is a WebContent self-surface,
   not a UIProcess primitive. **[P]** for the path, **[I]** for the map name.

8. **Verdict: closed as a UIProcess memory-safety lead.** DoS-only at most
   (an invalid body is expected to terminate the WebContent via the
   `didReceiveInvalidMessage` policy **[I]**; zero ID terminates the WebContent;
   a huge *valid* label is bounded by the frame the WebContent can send). Do not
   burn boots on duplicate IDs, `0xffffffff`, or many distinct IDs. If one boot
   is spent, spend it on the truncated-oversize length only to confirm the
   invalid-message path kills the renderer and not the UIProcess.

---

## 1. Handler `0x512900` (`file 0x516900`) — decode and bounds

### 1.1 u64 `commandID` (0x512924..0x512974)

```
512924  48 8b 47 08              mov    rax,[rdi+8]          ; pos
512928  48 8b 57 10              mov    rdx,[rdi+0x10]       ; end
51292c  48 83 c0 07              add    rax,7
512930  48 83 e0 f8              and    rax,~7               ; aligned pos
512934  48 29 c2                 sub    rdx,rax              ; end-aligned
512937  40 0f 92 c6              setb   sil                  ; end < aligned
51293b  48 39 07                 cmp    [rdi],rax            ; base vs aligned
51293e  0f 97 c1                 seta   cl                   ; base > aligned
512941  48 83 fa 08              cmp    rdx,8
512945  0f 92 c2                 setb   dl                   ; end-aligned < 8
512948  40 08 f1                 or     cl,sil
51294b  08 d1                    or     cl,dl
51294d  0f 85 ea 00 00 00        jne    0x512a3d            ; -> invalid
512953  48 8d 50 08              lea    rdx,[rax+8]
512957  48 85 c0                 test   rax,rax             ; aligned==0?
51295a  49 89 56 08              mov    [r14+8],rdx         ; pos = aligned+8
51295e  0f 94 c2                 sete   dl
512961  08 ca                    or     dl,cl
512963  74 0c                    je     0x512971
512965  49 c7 46 08 00..00       mov    [r14+8],0           ; invalid marker
51296d  31 c0                    xor    eax,eax
51296f  eb 05                    jmp    0x512976
512971  4c 8b 38                 mov    r15,[rax]           ; commandID
512974  b0 01                    mov    al,1
```

The three failure flags (`base > aligned`, `end < aligned`, `end-aligned < 8`)
OR into `cl`; on failure the routine sets `[Decoder+8] = 0` (the invalid
marker) and returns through the same path as a failed field. The read at
`0x512971` is therefore inside `[base,end-8]`. There is no integer overflow:
the pointer arithmetic is 64-bit on a userspace buffer. **[P]**

### 1.2 `WTF::String` label — `0x708410` (`file 0x70c410`)

`0x51297e` sets `rdi = &out` (`rbp-0x38`), `rsi = Decoder`, and calls
`0x708410`; `0x51298a..0x51298e` require the returned success byte
(`[rbp-0x30]`) to be non-zero, otherwise invalid. **[P]**

`0x708410` is the `ArgumentCoder<WTF::String>::decode`:

```
708410  48 8b 56 08              mov    rdx,[rsi+8]          ; pos
708417  48 8b 7e 10              mov    rdi,[rsi+0x10]       ; end
70841b  4c 8b 06                 mov    r8,[rsi]             ; base
70841e  48 83 c2 03              add    rdx,3
708425  48 83 e2 fc              and    rdx,~3               ; 4-aligned
708429  48 29 d1                 sub    rcx,rdx             ; rcx=end-aligned
70842c  41 0f 92 c1              setb   r9b                 ; end < aligned
708430  49 39 d0                 cmp    r8,rdx
708433  41 0f 97 c2              seta   r10b                ; base > aligned
708437  48 83 f9 04              cmp    rcx,4
70843b  0f 92 c1                 setb   cl                  ; <4 bytes
70843e/8445                     or     ...
70844b  0f 85 0f 01 00 00        jne    0x708560            ; fail
70847c  8b 12                    mov    edx,[rdx]           ; length (u32->u64)
70847e  41 ba ff ff ff ff        mov    r10d,0xffffffff
708484  4c 39 d2                 cmp    rdx,r10
708487  74 36                    je     0x7084bf            ; NULL STRING
7084bf  48 c7 00 00 00 00 00     mov    [rax],0             ; out = null String
7084c6  e9 89 00 00 00           jmp    0x708554
708554  b1 01                    mov    cl,1
708556  88 48 08                 mov    [rax+8],cl          ; success
```

Length `0xffffffff` takes the null-`String` branch: `0x7084bf` writes
`[out] = 0` and returns success, consuming only the 4-byte length. It does
**not** read an is8bit byte or data. **[P]**

For a non-null length:

* **is8bit bounds** (`0x708489..0x7084a0`): requires `base <= newpos`,
  `end > newpos`, then `0x7084cb` reads the byte, `0x7084cf` rejects values
  `>= 2`.
* **8-bit data** (`0x7084da..0x7084fc`):
  ```
  7084da  48 29 cf        sub    rdi,rcx        ; remaining = end-(aligned+5)
  7084dd  48 39 d7        cmp    rdi,rdx        ; remaining vs length
  7084e0  0f 82 89 00..   jb     0x70856f       ; remaining < length -> fail
  7084e6  4c 8d 04 11     lea    r8,[rcx+rdx]   ; new pos
  7084ea  4c 89 46 08     mov    [rsi+8],r8
  7084ee  48 39 d7        cmp    rdi,rdx
  7084f1  72 4c           jb     0x70853f       ; fail
  7084f3  48 89 c7        mov    rdi,rax        ; &out
  7084f6  48 89 ce        mov    rsi,rcx        ; data
  7084f9  48 89 c3        mov    rbx,rax
  7084fc  e8 df d1 90 ff  call   0x156e0        ; StringImpl::create(out,data,length)
  ```
* **16-bit data** (`0x708503..0x70854c`):
  ```
  708503  48 ff c1        inc    rcx            ; aligned+6
  708506  4c 8d 0c 12     lea    r9,[rdx+rdx]   ; 2*length, 64-bit
  70850e  48 29 cf        sub    rdi,rcx
  70851c  4c 39 cf        cmp    rdi,r9
  70851f  40 0f 92 c7     setb   dil            ; remaining < 2*length
  708529  75 4c           jne    0x708577      ; fail
  70852b  48 8d 3c 51     lea    rdi,[rcx+rdx*2]
  70854c  e8 8f a4 ab ff  call   0x1c29e0       ; 16-bit StringImpl::create
  ```

Failure path `0x708560`/`0x708454` sets `[Decoder+8] = 0` and the success byte to
0; it never reads past `end`. There is **no integer overflow**: `length` is
zero-extended to 64 bits by `mov edx,[rdx]`, and `2*length` is a 64-bit `lea`.
**[P]**

### 1.3 What the invalid marker does

The handler's failure paths (`0x512a33`, and the String failure via
`0x512a33`) execute `mov qword ptr [r14+8], 0` — the same invalid marker that
`0x708410` writes on failure. The generated dispatcher treats a zero position as
"invalid" and calls `0x70ce10 dispatchDidReceiveInvalidMessage(conn,name)`,
which allocates a small completion and calls the `IPC::Connection::Client`'s
`didReceiveInvalidMessage` virtual. **[P]** for the dispatch. In WebKit that
client policy terminates the WebContent; the concrete PS5 client lives outside
`libSceNKWebKit`, so the termination itself is **[I]**. Either way the handler
is not run with a partial/attacker body. **[P]**

### 1.4 Message-size bound

* The `Decoder` layout is `[+0] = buffer start`, `[+8] = position`,
  `[+0x10] = buffer end`. `0x708410` bounds every read against `[+0x10]`. **[P]**
* `Message::~Message` (`0x710a70`, `file 0x714a70`) computes the owned allocation
  as `[+0x10] - [+0]` (`0x710a9a..0x710aa4`) and frees exactly that many bytes.
  Therefore `[+0x10]` is the allocation end, not an attacker-declared field:
  a mismatch would already produce a wrong-size free on every message. **[P]**
* No explicit absolute maximum frame size was found in the receive code
  (`0x7090a0`/`0x70a...`/`0x70d...`). The `0x1fffffff` constants at
  `0x70a5d0`, `0x70b411`, `0x70f778` are hash-container growth caps
  (`size + size/4`), not frame-size caps. The practical cap is the sender's
  ability to allocate and write the frame. **[I]** (no absolute cap located)

**Bottom line for the declared length:** the decoder only accepts a length that
is actually present in the frame, so an oversize declared length is a clean
decode failure, not an OOB read. The allocation is at most the frame size (no
amplification); peak UIProcess memory is roughly the frame buffer plus one
`StringImpl` of `length` (about 2× the frame for an 8-bit label). **[P]**

---

## 2. `WebEditCommandProxy` lifetime, page registry, undo path

### 2.1 Construction (0x752790, `file 0x756790`) — layout is `0x28`

`WebPageProxy::registerEditCommand` allocates the object:

```
78b682  bf 28 00 00 00        mov    edi,0x28
78b687  49 89 d7              mov    r15,rdx          ; &label String
78b68a  49 89 f4              mov    r12,rsi          ; commandID
78b68d  e8 de a7 b9 ff        call   0x325e70         ; malloc(0x28)
78b692  48 89 c7              mov    rdi,rax
78b695  4c 89 e6              mov    rsi,r12
78b698  4c 89 fa              mov    rdx,r15
78b69b  4c 89 f1              mov    rcx,r14          ; WebPageProxy*
78b69e  48 89 c3              mov    rbx,rax
78b6a1  e8 ea 70 fc ff        call   0x752790         ; WebEditCommandProxy ctor
```

Ctor `0x752790`:

```
7527a2  c7 47 08 01 00 00 00  mov    dword [rdi+8],1      ; refcount
7527bd  lea    rax,[vtable 0x31be700]
7527c4  48 89 03              mov    [rbx],rax            ; vptr
7527c7  4c 89 63 10           mov    [rbx+0x10],r12       ; m_commandID (u64)
7527cb  49 8b 07              mov    rax,[r15]            ; StringImpl*
7527ce  48 85 c0              test   rax,rax
7527d1  74 03                 je     0x7527d6
7527d3  83 00 02              add    dword [rax],2        ; StringImpl ref +2
7527d6  48 89 43 18           mov    [rbx+0x18],rax       ; m_label
7527da..752832                 weak ref to WebPageProxy -> [rbx+0x20]
752836..752879                 tail-call 0x78c710(page, proxy)
```

The label is **not copied**: only the `StringImpl*` is stored with a refcount
increment (WTF uses +2 per reference). The length was already validated by the
decoder. Size `0x28` exactly matches the last field (`+0x20`, 8 bytes). **[P]**

### 2.2 `WebPageProxy::registerEditCommand` (0x78b650, `file 0x78f650`)

```
78b676  4c 39 2f              cmp    [rdi],r13          ; WebPageProxy vt 0x31bc240
78b6ba  48 83 7b 10 00        cmp    qword [rbx+0x10],0  ; commandID == 0 ?
78b6bf  74 6a                 je     0x78b72b           ; MESSAGE_CHECK fail
78b6ca  49 8b 46 38           mov    rax,[r14+0x38]      ; PageClient weak impl
78b6ce  lea    rcx,[0x318d6c8]                       ; PageClient vtable
78b6d5  48 8b 78 08           mov    rdi,[rax+8]         ; PageClient*
78b6d9  48 8b 07              mov    rax,[rdi]           ; vptr
78b6dc  48 39 c8              cmp    rax,rcx
78b6df  0f 85 cb 00 00 00     jne    0x78b7b0           ; ud2 (CFI)
78b6e5  48 8d 75 c8           lea    rsi,[rbp-0x38]      ; &Ref<WebEditCommandProxy>
78b6e9  31 d2                 xor    edx,edx             ; UndoOrRedo::Undo
78b6eb  ff 90 20 01 00 00     call   qword [rax+0x120]   ; PageClient::registerEditCommand
78b6f1  48 8b 5d c8           mov    rbx,[rbp-0x38]
78b6f5  48 c7 45 c8 00..      mov    [rbp-0x38],0
78b6fd  48 85 db              test   rbx,rbx
78b700  74 06                 je     0x78b708
78b702  f0 ff 4b 08           lock dec dword [rbx+8] ; proxy refcount--
78b706  74 61                 je     0x78b769           ; -> destroy
```

`page+0x38` is a `WeakPtr` implementation: the code does the same two-level
load as the proxy's own weak page at `0x75283d` (`[impl+8]` = object). The
CFI check requires the PageClient object's vptr to be exactly `0x318d6c8`.
**[P]**

`MESSAGE_CHECK(commandID != 0)` failure (`0x78b72b..0x78b757`) walks
`[WebPageProxy+0xd0]` (the process) and sets `[process+0x80]+0x62 = 1`
(mark-currently-dispatched-message-invalid). The UIProcess then terminates the
WebContent. This is a self-DoS, not UI corruption. **[P]**

### 2.3 The PageClient virtual at `+0x120` is a `ret` (key finding)

The vtable at RVA `0x318d6c8` (`file 0x31916c8`) is zero in the raw file; the
loader fills it from `DT_RELA` (file `0x3457080`). The relevant entries:

| slot | RELA `r_offset` | addend | bytes at addend | meaning |
|---|---|---|---|---|
| `+0x120` | `0x318d7e8` | `0x1750` | `c3` | `ret` — `registerEditCommand` |
| `+0x128` | `0x318d7f0` | `0x1750` | `c3` | `ret` — clear/other |
| `+0x130` | `0x318d7f8` | `0x5b90` | `31 c0 c3` | `xor eax,eax; ret`; sibling PageClient virtual (undo/redo family) |
| `+0x138` | `0x318d800` | `0x1750` | `c3` | `ret`; sibling PageClient virtual |

There is exactly one relocation for each slot, type 8 (`R_X86_64_RELATIVE`),
symbol 0. The CFI check at `0x78b6dc` passes only for this vtable, so the call
at `0x78b6eb` executes `ret`. It does not move the `Ref`; the caller's
`lock dec [rbx+8]` therefore reaches zero and `0x78b769` destroys the proxy via
its vtable `+0x8`. **[P]**

**Security consequence:** on the static 14.00 image, `0x58d` does **not** reach
an app-side `PageClient::registerEditCommand`. The object is allocated,
registered in the page's pointer set, immediately unregistered and freed. The
handler has no persistent UIProcess state and no attacker-controlled pointer
arithmetic. **[P]**

Caveat: this assumes the runtime image is not patching vtable slots. No static
evidence of such patching was found; the CFI check is on the vptr, so patching
the *slot* would still pass. Treat "no app call" as **[P] for the file, [I] for
the exact running process**.

### 2.4 Page registry at `page+0x160` — keyed by proxy pointer

Ctor tail `0x78c710` (`file 0x790710`) hashes `rsi` (the proxy pointer) and
stores it in a hash table at `page+0x160`:

```
78c717  48 8b 87 60 01 00 00  mov    rax,[rdi+0x160]
78c71e  48 81 c7 60 01 00 00  add    rdi,0x160
78c72d  be 08 00 00 00        mov    esi,8
78c732  31 d2                 xor    edx,edx
78c737  e8 84 63 f5 ff        call   0x6e2ac0          ; HashSet init/grow
...
78c7c0  49 39 f3              cmp    r11,rsi           ; existing key == proxy?
...
78c7fc  48 89 32              mov    [rdx],rsi         ; insert proxy pointer
```

Dtor `0x7528a0` calls `0x78c880` (`file 0x790880`) with the same proxy pointer,
which probes the same hash and removes it:

```
78c8a2  48 8b 87 60 01 00 00  mov    rax,[rdi+0x160]
...
78c90a  4c 8b 04 d0           mov    r8,[rax+rdx*8]
78c90e  49 39 f0              cmp    r8,rsi
...
78c943  48 8d bb 60 01 00 00  lea    rdi,[rbx+0x160]
78c94a  48 c7 04 d0 ff..      mov    qword [rax+rdx*8],-1  ; tombstone
```

No commandID is used as a key, and there is no commandID map in this module's
UIProcess code. Duplicate IDs are simply distinct live objects (transient on
this build). **[P]**

### 2.5 Destructor `0x7528a0` (`file 0x7568a0`)

```
7528b4  48 8b 7f 20           mov    rdi,[rdi+0x20]     ; weak page impl
7528bd  48 8b 47 08           mov    rax,[rdi+8]        ; WebPageProxy*
7528ca  ... CFI: [rax-0x10] == expected vtable ...
752907  48 89 de              mov    rsi,rbx            ; proxy
75290a  48 89 c7              mov    rdi,rax            ; page
75290d  e8 6e 9f 03 00        call   0x78c880          ; remove from page set
752912  48 8b 7b 20           mov    rdi,[rbx+0x20]
752916  48 c7 43 20 00..      mov    qword [rbx+0x20],0
752923  f0 ff 0f              lock dec dword [rdi] ; release weak impl
752928  4c 8b 73 18           mov    r14,[rbx+0x18]     ; label StringImpl
752939  41 8b 06              mov    eax,[r14]
75293c  83 c0 fe              add    eax,-2             ; drop String ref
75293f  74 08                 je     0x752949          ; free StringImpl
```

If the page weak ref is already null, removal is skipped and the object is still
freed; no dangling use of the page. **[P]**

### 2.6 Optional `0x5e8 WebPage_DidRemoveEditCommand` feedback

After removing the proxy from the page set, `0x78c880` may send a message back
to the WebContent:

```
78c9b2  80 bb 41 02 00 00 00  cmp    byte [rbx+0x241],0
78c9b9  0f 85 e5 00 00 00     jne    0x78caa4           ; skip
78c9bf  80 bb 40 02 00 00 00  cmp    byte [rbx+0x240],0
78c9c6  0f 84 d8 00 00 00     je     0x78caa4           ; skip
78c9cc  48 8b 43 20           mov    rax,[rbx+0x20]     ; MessageSender
...
78ca0f  4c 8b 66 10           mov    r12,[rsi+0x10]     ; commandID
78ca1d  bf 40 02 00 00        mov    edi,0x240
78ca25  e8 46 94 b9 ff        call   0x325e70          ; malloc encoder
78ca2d  be e8 05 00 00        mov    esi,0x5e8
78ca32  4c 89 f2              mov    rdx,r14            ; destination pageID
78ca38  e8 83 43 f8 ff        call   0x710dc0          ; Encoder(0x5e8, pageID)
78ca3d  be 08 00 00 00        mov    esi,8
78ca42  ba 08 00 00 00        mov    edx,8
78ca47  4c 89 ff              mov    rdi,r15
78ca4e  e8 cd 49 f8 ff        call   0x711420          ; reserve(8,8)
78ca53  4c 89 20              mov    [rax],r12          ; commandID
78ca81  ff 50 10              call   [rax+0x10]         ; MessageSender::sendMessage(...,0)
```

The wire record `0x5e8` (`file 0x3269430`) is
`00..00 89 00 ..` → class `0x89`, allow `0x00`; the name table places
`WebPage_DidRemoveEditCommand` next to it. **[P]** for the record and send;
**[I]** for the exact source-level flag names at `page+0x240/+0x241`.

The WebContent-side handler is safe with an unknown ID:

* dispatcher `0x5587d0` (`file 0x55c7d0`), jump table at RVA `0x3021d58`,
  index `0x5e8-0x5bc = 0x2c` → `0x55896e`; that calls `0x5642e0`.
* `0x5642e0` decodes an aligned u64 with the same bounds pattern as `0x512900`
  (`0x5642e0..0x56433e`), then a CFI check and `jmp 0x40c700`.
* `0x40c700` is a thunk to `0x90dba0`, a `HashMap<WebUndoStepID,...>::remove`
  at `WebPage+0xe8`. It hashes the ID, probes, compares keys, and if the key is
  absent (`0x90dc40` empty slot → `0x90dc60` end computation → `0x90dc74`
  compare to end → `0x90dd33`) returns without touching anything. No
  dereference of the attacker value. **[P]**

Thus the only externally visible consequence of the no-op path is one extra
async `0x5e8` to our own WebContent, carrying our chosen ID, handled as a
no-op removal.

---

## 3. Wire encoder constraints — can length and bytes diverge?

### 3.1 `0x708330` (String encode)

```
70833e  48 8b 06        mov    rax,[rsi]        ; StringImpl*
708349  44 8b 60 10     mov    r12d,[rax+0x10]  ; flags
70834d  8b 58 04        mov    ebx,[rax+4]      ; length (u32)
708360  41 83 e4 04     and    r12d,4           ; is8Bit
708367  41 c1 ed 02     shr    r13d,2           ; 1 if 8-bit
70836b  e8 b0 90 00 00  call   0x711420         ; reserve(4,4)
70837d  89 18           mov    [rax],ebx        ; write length
70837f  e8 9c 90 00 00  call   0x711420         ; reserve(1,1)
708384  44 88 28        mov    [rax],r13b       ; write is8Bit
70838a  45 85 e4        test   r12d,r12d
70838d  75 32           jne    0x7083c1        ; 8-bit path
...
7083cf  48 01 db        add    rbx,rbx         ; 16-bit: 2*length
7083e7  e8 34 90 00 00  call   0x711420         ; reserve(size,align)
7083f2  ...             jmp    0x2adc580       ; memcpy(data, 2*length)
```

So `0x708330` **always keeps the length and the copied data consistent**, as
long as the `StringImpl` is well-formed. It trusts `[impl+4]` and `[impl+8]`; a
forged `StringImpl` with a larger length than its buffer causes an OOB **read in
the WebContent** during the `memcpy`, and the resulting wire string is still
self-consistent (length equals the number of bytes copied). That is a
WebContent-side info leak/DoS, not a UIProcess bug. **[P]**

### 3.2 `0x711420` reserve is size-safe

`0x711420` aligns the position up to `rsi`, computes `needed = aligned + rdx`,
and if `needed > capacity` grows by doubling (`(cap+0xfff)&~0xfff`, then
`x += x`) until `>= needed`, `malloc`s, `memcpy`s the old buffer, and returns
`buffer + aligned`. For `length <= 0xffffffff` and `size <= 0x100000007`, the
doubling loop cannot 64-bit-overflow. It zero-fills only the alignment padding,
not the `size` bytes, so unwritten reserved bytes contain old heap data
(WebContent heap leak into the frame, if you skip appends). **[P]**

### 3.3 `store_rax` gadget `0x385af` (`file 0x3c5af`)

```
385af  48 89 07   mov [rdi],rax
385b2  c3         ret
```

An 8-byte write. A sibling `0x385b0` is `89 07 c3` (`mov [rdi],eax; ret`, 4-byte
store). Use the 4-byte store where only 4 bytes were reserved. **[P]**

### 3.4 Malformed-body recipe (inconsistent String on the wire)

Because the decoder's `end` is the true frame end, an inconsistent body is
**detected**, not accepted. The minimal truncated-oversize body:

```
enc = 0x325e70(0x240)                 ; malloc
0x710dc0(enc, 0x58d, pageID)          ; Encoder(msg,dest)

; commandID: reserve(8, align 8), then 8-byte store
p = 0x711420(enc, 8, 8)               ; rsi=align, rdx=size
store_rax(p, 0x1122334455667788)      ; rdi=p, rax=id, call 0x385af

; String: reserve(8, align 4) so the 8-byte store is in-bounds;
; bytes: [0..3]=0x7fffffff length, [4]=1 is8Bit, [5..7]=0 pad
q = 0x711420(enc, 4, 8)
store_rax(q, 0x000000017fffffff)      ; length=0x7fffffff, is8bit=1
; no data appended

0x710ee0(enc, 1)                      ; header bit0 (allowed)
S = scratch; *S = enc
0x70b210(conn, S, 1, 0x100000002)     ; send
```

Wire body: `cmd[8] | len=7fffffff | is8bit=1 | 00 00 00`. The UIProcess
`0x708410` reads `length=0x7fffffff`, `is8bit=1`, `remaining=3`, compares at
`0x7084dd`/`0x7084e0`, takes `0x70856f`, writes `[Decoder+8]=0`; the handler
takes `0x512a33`; the dispatcher calls `0x70ce10`. **Expected: WebContent
terminated (policy [I]), UIProcess alive.** This is a negative test, not a
memory-safety probe. **[P]** for the decode failure; **[I]** for the concrete
termination.

For a null-string probe use `store_rax(q, 0x00000000ffffffff)`: the decoder
takes the `0x708487` → `0x7084bf` branch, consumes only 4 bytes, and the handler
runs normally with a null label. **[P]**

### 3.5 Encoder-control-field corruption is WebContent-only

A 4-byte reservation near the end of the inline buffer, e.g. position `0x1fc`,
returns `buffer+0x1fc = enc+0x20c`; an 8-byte `store_rax` then overwrites
`enc+0x210`, the encoder's buffer pointer. (An 8-byte reservation at `0x1f8`
returns `enc+0x208`, still inside the `0x200`-byte buffer; a 1-byte reservation
at `0x1ff` returns `enc+0x20f` and overruns 7 bytes past the buffer.) This can
corrupt the encoder in the **WebContent** (OOB read when the IPC thread
serializes, or a crash), but it cannot produce a UIProcess OOB: the receiver
still allocates and reads exactly the frame size declared by the sender, and the
`String` decoder still bounds against that frame. Already having WebContent
code execution, this is not a useful escalation. **[P]** for the overwrite;
**[I]** for any UIProcess consequence (none found).

---

## 4. Probe list, ordered by risk

| # | Probe | Expected observable | Worth a boot? |
|---|---|---|---|
| a | Valid String baseline (already run 1492) | handler runs; UI alive; optional `0x5e8` to WebContent; no growth | already done |
| b | `len=0x7fffffff` + truncated data (3.4) | `0x708410` fails; `didReceiveInvalidMessage`; **expected WebContent termination [I]**, UIProcess alive; no post-send JS marker | **only if** you want hardware confirmation of the invalid path; low value |
| c | `len=0xffffffff` | null String sentinel; handler runs with null label; same as (a) | no — no new information |
| d | duplicate commandID (two sends, same id) | two distinct transients; page set insert/remove twice; freed each time; no crash | no — pointer-keyed set, no ID map |
| e | many distinct IDs (N sends) | transient alloc/free per send; no persistent growth; possible `0x5e8` per send | no — static stub frees each proxy; only a CPU/message-rate DoS |

Notes:

* For (b), the renderer may die *before* printing a verdict; the useful log is
  the UIProcess/host side showing a WebContent termination, plus the absence of
  a UIProcess crash. It does not test a UIProcess memory-safety hypothesis.
* For (e), if you ever see UIProcess RSS growth, that would contradict the
  static stub and justify a follow-up; but the static image says each proxy is
  freed immediately.
* Do not use `commandID = 0`: `MESSAGE_CHECK` at `0x78b6bf` marks the message
  invalid (proven) and the UI is expected to terminate the WebContent
  (self-DoS, policy [I]; no UI effect).

---

## 5. Verdict

**Closed as a UIProcess memory-safety lead. DoS-only at most.** The malformed
body cannot over-read, over-allocate beyond the frame, or overflow; the proxy is
a fixed 0x28-byte object with a pointer-keyed registry and a no-op PageClient
virtual; the only feedback is a safe WebContent map removal.

If a memory-safety probe is still desired, the **only** candidate found is the
encoder-control-field overwrite in §3.5, and it is a WebContent-side primitive.
There is no viable UIProcess-corruption ROP sequence from `0x58d`.

### Minimal negative-test sequence (probe b), if a boot is spent

Prerequisites: `base`, `conn`, `pageID`, a zeroed scratch `S`.

```
R0  rdi=0x240; call base+0x325e70                    ; enc = malloc(0x240)
R1  rdi=enc; esi=0x58d; rdx=pageID; call base+0x710dc0
R2  rdi=enc; esi=8; edx=8; call base+0x711420        ; p
    rdi=p; rax=0x1122334455667788; call base+0x385af ; store_rax
R3  rdi=enc; esi=4; edx=8; call base+0x711420        ; q
    rdi=q; rax=0x000000017fffffff; call base+0x385af ; len=0x7fffffff, is8bit=1
R4  rdi=enc; esi=1; call base+0x710ee0               ; header bit0
R5  *(u64*)S=enc; rdi=conn; rsi=S; edx=1; ecx=0x100000002; call base+0x70b210
R6  if (*(u64*)S==0) emit "P58DBAD send=0|Sstar=0"
```

Expected markers: `P58D0 enc=...`, `P58D1 cmd=...`, `P58D2 q=...`,
`P58D3 flag=...`, `P58DBAD send=0|Sstar=0`, then **likely no** verdict marker if
the invalid-message policy terminates the renderer. Host side should show a
WebContent termination, not a UIProcess crash.

The valid-string baseline can be reused unchanged for (c)/(d)/(e); only the
length/id values differ.

---

## 6. PROVEN vs INFERRED

**PROVEN (bytes/disassembly):**

* The u64 and String decode bounds in `0x512900` and `0x708410`, including the
  `0xffffffff` null-string sentinel and the `2*length` 16-bit check.
* Failure sets `[Decoder+8]=0`; the dispatcher treats it as invalid and calls
  `0x70ce10`.
* `Message`'s allocation end is `[+0x10]`; the decoder bounds against it.
* The proxy is 0x28 bytes; commandID at `+0x10`; label `StringImpl*` at `+0x18`
  with `add dword [impl],2`; weak page at `+0x20`.
* `MESSAGE_CHECK` only tests `commandID != 0`.
* Page registry at `page+0x160` is keyed by proxy pointer, inserted in the ctor
  and removed in the dtor.
* PageClient vtable `0x318d6c8` `+0x120` is `0x1750` = `ret`; `+0x130` is
  `0x5b90` = `xor eax,eax; ret`; the caller decrefs and destroys the proxy
  because the Ref is not moved.
* The dtor may send `0x5e8` with the attacker commandID when
  `page+0x240 != 0` and `page+0x241 == 0`; the WebContent handler
  (`0x5587d0 → 0x55896e → 0x5642e0 → 0x90dba0`) safely removes an unknown key.
* Encoder `0x708330` keeps length/data consistent; `0x711420` cannot
  under-allocate for a u32 length; `0x385af` is an 8-byte `mov [rdi],rax; ret`.

**INFERRED (reason stated):**

* The running process uses the static vtable `0x318d6c8` without runtime slot
  patching, so no app-side `PageClient::registerEditCommand` executes. No
  static patching evidence; the CFI check is on the vptr.
* The observed page unresponsiveness is the pre-existing UIProcess sync wait /
  harness state, not an effect of this handler. It is nondeterministic and the
  handler's only persistent-looking path is a no-op.
* The WebContent map at `WebPage+0xe8` is `m_editCommandMap`; the `0x5e8`
  handler is `WebPage::didRemoveEditCommand`. Behaviour (hash remove) is proven;
  the source name is inferred from the string table and call shape.
* No absolute maximum frame size was located. The practical cap is the
  WebContent's ability to allocate/write the frame; the `0x1fffffff` constants
  are container growth caps.

---

## 7. Address / file table

| RVA | file | item |
|---|---|---|
| `0x512900` | `0x516900` | `WebPageProxy_RegisterEditCommandForUndo` handler |
| `0x512924` | `0x516924` | u64 commandID decode (bounds) |
| `0x512985` | `0x516985` | `call 0x708410` String decode |
| `0x512a33` | `0x516a33` | invalid marker `[Decoder+8]=0` |
| `0x708410` | `0x70c410` | `ArgumentCoder<WTF::String>::decode` |
| `0x4087f0` | `0x40c7f0` | thunk `jmp 0x78b650` |
| `0x78b650` | `0x78f650` | `WebPageProxy::registerEditCommand` |
| `0x752790` | `0x756790` | `WebEditCommandProxy` ctor |
| `0x7528a0` | `0x7568a0` | `WebEditCommandProxy` dtor |
| `0x78c710` | `0x790710` | page registry insert (proxy pointer) |
| `0x78c880` | `0x790880` | page registry remove + optional `0x5e8` |
| `0x318d6c8` | `0x31916c8` | PageClient vtable (zero in file; RELA-filled) |
| `0x3457080` | — | `DT_RELA` table (type 8) |
| `0x31bc240` | `0x31c0240` | WebPageProxy vtable (CFI at 0x78b676) |
| `0x31be700` | `0x31c2700` | `WebEditCommandProxy` vtable |
| `0x325f5b0` | `0x32635b0` | wire-ID table (16-byte records) |
| `0x3268e80` | — | `0x58d` record `00.. 8a 01 ..` |
| `0x3269430` | — | `0x5e8` record `00.. 89 00 ..` |
| `0x710a70` | `0x714a70` | `Message` dtor (frees `end-start`) |
| `0x708330` | `0x70c330` | WTF::String encode |
| `0x711420` | `0x715420` | Encoder::reserve |
| `0x385af` | `0x3c5af` | `mov [rdi],rax; ret` |
| `0x385b0` | `0x3c5b0` | `mov [rdi],eax; ret` |
| `0x710ee0` | `0x714ee0` | set header flag (1 = bit0) |
| `0x70b210` | `0x70f210` | `Connection::sendMessage` |
| `0x325e70` | `0x329e70` | module malloc |
| `0x70ce10` | `0x710e10` | `dispatchDidReceiveInvalidMessage` |
| `0x5587d0` | `0x55c7d0` | WebPage generic dispatcher (WebContent side) |
| `0x55896e` | `0x55c96e` | `0x5e8` case |
| `0x5642e0` | `0x5682e0` | `didRemoveEditCommand` decode wrapper |
| `0x90dba0` | `0x911ba0` | `WebPage+0xe8` hash-map remove |
| `0x1750` | `0x5750` | `ret` stub (PageClient `+0x120`) |
| `0x5b90` | `0x9b90` | `xor eax,eax; ret` (PageClient `+0x130`) |
