# libSceNKWebKit.sprx — WebPage IPC sender analysis (14.00, read-only)

Module-relative VAs. Runtime = `base + VA`; `base = targets.ap - 0x3145ab0`.
Text file off = VA+0x4000, rodata VA 0x2ae0000, data VA 0x3134000.
Static data here was rebuilt by applying DT_RELA (0x3457080, 0x50aba0) — vtable
slots in the raw file are zero, so trust these relocated values.

## 0. TL;DR

* `0x914650` is a generated `WebKit::WebPage` message sender. `this` = **WebPage\***,
  the same pointer stored in the WebProcess page map (primary vtable `0x31bc320`).
* `this+0x20` is the embedded **IPC::MessageSender** base subobject
  (vptr `0x31bc398`), not a connection.
* send slot `[vtable+0x10]` = `0x7144d0` = `MessageSender::sendMessage(Encoder&, options)`
  -> `0x70b210(conn, &enc, options, 0)`.
* The previous failure was reading `[0x31bc320+0x10]` (WebPage's 3rd normal virtual,
  `0x3b9420`, `mov eax,0x7b; ret`) instead of `[0x31bc398+0x10]`.
* The hang is because generated senders pass `options=4`
  (`DispatchMessageEvenWhenWaitingForSyncReply`). When `[conn+0x5c] != 0` and the
  caller is the main thread, `0x70b210` builds a sync `WrappedAsyncMessageForTesting`
  (msg 0x9c2) and calls `0x70b850`, which waits. Use `options=0` for a plain async send.
* Success = `0x70b210` zeroes the caller's `Encoder*` slot (`*rsi`) at `0x70b59c`;
  `[conn+0xc0]` (outgoing queue index) advances. Otherwise free the encoder.

## 1. What is `this` for 0x914650?

Direct caller (only one `e8` reference in-module): `0x104640`, at `0x10468a`.

`0x104640(WebPage* this, const WTF::String* s, void* opt)`:
* copies `String` through `0x238180` (WTF::String copy ctor),
* calls `0x914650(this, &stringCopy, rdx)`,
* destroys the copy.

`0x914650(rdi, rsi, rdx)`:
1. CFI-checks `[rdi+0x20]` as a vptr against range end `0x31bcd58` and bitmap
   `0x2ee7a0b` (so `0x31bc320` itself is *rejected*; only `0x31bc398`-style
   MessageSender vtables pass at this site).
2. `rbx = rdi + 0x20` (MessageSender subobject); `r15 = rdx`, `r14 = rsi`.
3. `call 0x86b2c0` = `WebProcess::singleton()`; return value is unused
   (lazy-init side effect; exact reason uncertain).
4. `0x86ae90(&tmp, rdx)` — builds a RefPtr-like value from arg3 (null stays null).
5. `call [rbx_vtable+0x28]` = destination ID; `esi=0x577`; `call 0x710dc0`
   (`Encoder::Encoder(msgID, destID)`) on `malloc(0x240)`.
6. `0x708330(enc, rsi)` encodes a `WTF::String` (reads `[rsi]` StringImpl,
   `[impl+4]` length, `[impl+0x10]&4` 8-bit flag).
7. `0x71ad10(&tmp, enc)` encodes the RefPtr/optional; null -> `0xffffffff`.
8. `lea rsi,[rbp-0x38]` (&enc), `mov edx,4`, `call [rbx_vtable+0x10]`.

Evidence `this` is WebPage, not WebProcess/IPC client:
* `0x8feb00` (destID slot) does `cmp qword [rdi-0x20], 0x31bc320; jne ud2;
  mov rax,[rdi+8]` — i.e. it requires the complete object's vptr to be the
  WebPage vtable `0x31bc320` and returns `[WebPage+0x28]`.
* WebPage destructor `0x8fd6f0` installs `[obj]=0x31bc320`, `[obj+0x10]=0x31bc368`,
  `[obj+0x20]=0x31bc398`, and unregisters key `[obj+0x28]` from
  `WebProcess::singleton()`'s page map (via `0x86d460`/`0x9199a0`).
* WebPage ctor `0x8f7bf0` stores the same three vptrs and `[obj+0x28]=pageID`.

So: `this+0x20` is the IPC::MessageSender subobject (base subobject at
complete-object offset 0x20), and `this+0x28` is the PageIdentifier.

## 2. Sender object and slot +0x10

`WebPage+0x20` -> vtable **0x31bc398** (Sony headerless vtable: vptr points at
slot 0; slots are dtor1, dtor2, then interface methods):

```
0x31bc398 +0x00 = 0x8fea50   complete dtor
0x31bc398 +0x08 = 0x8feab0   deleting dtor
0x31bc398 +0x10 = 0x7144d0   MessageSender::sendMessage(Encoder&, OptionSet)
0x31bc398 +0x18 = 0x714530   sendMessage(unique_ptr<Encoder>&&, ...)
0x31bc398 +0x20 = 0x8efa80   messageSenderConnection()
0x31bc398 +0x28 = 0x8feb00   messageSenderDestinationID()
```

`0x7144d0` (verified):
```
CFI check [rdi]; rbx=rsi; call [vtable+0x20]   ; connection
mov rdi,rax; mov rsi,rbx; movzx edx,options; xor ecx,ecx
call 0x70b210
test al,al; sete al; ret
```
`0x8efa80` (connection): `call 0x86b2c0` (WebProcess::singleton), CFI-check its
vtable, `mov rax,[rax+0x20]` -> returns `conn = *(WP+0x20)`.
`0x8feb00` (destID): verifies `[rdi-0x20]==0x31bc320`, returns `[rdi+8]`
-> `[WebPage+0x28]` (pageID).

`0x70b210` is therefore the real send (it enqueues the encoder; it does not
write the socket inline). It takes `Encoder*&` (rsi = address of the encoder
pointer), and on the normal path stores the pointer into the connection queue
(`[conn+0xc8][ [conn+0xc0] ]`) and zeroes the caller's slot at `0x70b59c`.

## 3. Exact pointer chain (runtime)

```
base       = targets.ap - 0x3145ab0
WP         = *(u64*)(base+0x336e268)     ; WebProcess singleton
conn       = *(u64*)(WP+0x20)            ; IPC::Connection*
map        = *(u64*)(WP+0x78)            ; HashMap<PageIdentifier, Ref<WebPage>>
WebPage*   = map_lookup(map, pageID)     ; value you already have
; sanity checks:
*(u64*)(WebPage+0x00) == base+0x31bc320  ; primary vtable
*(u64*)(WebPage+0x20) == base+0x31bc398  ; MessageSender vtable
*(u64*)(WebPage+0x28) == pageID          ; destination ID
sender     = WebPage+0x20
vtbl       = *(u64*)sender               ; = base+0x31bc398
send_fn    = *(u64*)(vtbl+0x10)          ; = base+0x7144d0
conn_fn    = *(u64*)(vtbl+0x20)          ; = base+0x8efa80
destid_fn  = *(u64*)(vtbl+0x28)          ; = base+0x8feb00
```

Do not treat `WebPage+0x20` as the connection pointer: it is the MessageSender
subobject's vptr. The connection is `*(WP+0x20)`.

## 4. Why 0x70b210 with a normal encoder hangs; correct options

`0x70b210` (Connection::sendMessage(Encoder*&, OptionSet, ...)):
* requires `*(u8*)(conn+0x21) == 1`, else early return (no enqueue).
* if `isMainThread()` (`0x67220`) && `*(u32*)(conn+0x5c) != 0` &&
  (`(options & 4) != 0` || message table byte == 0xa2):
  - allocates a second encoder for msg **0x9c2 = "WrappedAsyncMessageForTesting"**
    (table entry `0x325f5b0 + 0x9c2*16`, byte8 = 0xa2; 0x577 byte8 = 0x8a),
  - copies the original encoder into it (`0x710f50`), sets flag 4 (`0x710f30`),
  - calls `0x70b850` (sync-send/wait path) -> in the injected context this does
    not return (deadlock: we are not inside WebKit's sync-reply bookkeeping).
* otherwise it sets encoder flags from options and enqueues:
  - options bit0 (1): `0x710ee0(enc,1)` sets header bit0 ("fully synchronous
    testing" flag)
  - options bit1 (2): sets header bit1
  - options bit2 (4): `DispatchMessageEvenWhenWaitingForSyncReply` — only the
    wrap decision above, no header flag.
* normal enqueue zeroes `*(Encoder**)rsi` and increments `[conn+0xc0]`;
  returns 0 on that path (`0x7144d0` inverts it with `sete`, so its return 1
  means "accepted").

`0x70b190` is not a connection-state setter. It only:
`malloc(0x240); Encoder::Encoder(out, msgID=arg3, destID=arg4); append an
8-byte sync-request ID from global counter 0x33730d0 to the body; store the ID
to *arg5`. That extra 8-byte field is harmless to the handler, and the probe
succeeded because it passed `options=1` (bit2 clear) -> normal enqueue path.
The encoder built by 0x710dc0 is layout-identical (same ctor), so the "normal
encoder" was not the problem; `options=4` with `conn+0x5c != 0` was.

Correct direct async call:
```
rdi = conn
rsi = &enc            ; address of Encoder* variable (ownership in/out)
edx = 0               ; plain async; 4 only if *(u32*)(conn+0x5c)==0
ecx = 0
call base+0x70b210
; success: eax==0 && enc == 0 ; failure: enc stays non-null -> free it
```

## 5. Concrete send sequence (no generated 0x914650, avoids options=4)

Scratch RW block `S` (zeroed): `[S+0]` = Encoder* slot, `[S+8]` = null String,
`[S+0x10]` = RefPtr temp. Example ROP/JOP call chain (args in registers):

```
; --- resolve ---
rax = *(u64*)(base+0x336e268)     ; WP
r15 = *(u64*)(rax+0x20)           ; conn
rbx = WebPage*                    ; from map
; verify [rbx]==base+0x31bc320, [rbx+0x20]==base+0x31bc398, [rbx+0x28]==pageID

; --- encoder for message 0x577 (WebPageProxy_HandleMessage) ---
rdi = 0x240
call base+0x325e70                ; rax = enc
r12 = rax
rdi = r12 ; esi = 0x577 ; rdx = *(u64*)(rbx+0x28)
call base+0x710dc0

; --- body: null WTF::String ---
*(u64*)(S+8) = 0
rdi = r12 ; rsi = S+8
call base+0x708330                ; writes 0xffffffff length

; --- body: null RefPtr/optional arg (rdx=0 in the generated sender) ---
rdi = S+0x10 ; rsi = 0
call base+0x86ae90
rdi = S+0x10 ; rsi = r12
call base+0x71ad10                ; writes 0xffffffff

; --- send via MessageSender (recommended) ---
*(u64*)(S+0) = r12
rdi = rbx+0x20                    ; MessageSender subobject
rsi = S+0                         ; &Encoder*
edx = 0                           ; do NOT use 4 while [conn+0x5c]!=0
call base+0x7144d0                ; -> [vtbl+0x20] -> 0x70b210(conn,&enc,0,0)

; --- equivalent direct call ---
; rdi=r15 ; rsi=S+0 ; edx=0 ; ecx=0 ; call base+0x70b210

; --- observe success ---
if (*(u64*)(S+0) == 0)  success   ; ownership taken, queued
else                    { rdi=*(u64*)(S+0); call base+0x710e20;
                          rdi=*(u64*)(S+0); call base+0xd6260; }
; extra: *(u64*)(conn+0xc0) (queue tail) advanced; conn+0x21 must have been 1
```

If you prefer the generated function `0x914650`, its correct `this` is
`WebPage*` (it adds 0x20 itself), `rsi` = address of a WTF::String object,
`rdx` = raw RefPtr-like pointer (0 is valid -> null). It will work only if
`*(u32*)(conn+0x5c)==0`; otherwise it hits the 0x9c2 sync-wrap path and hangs.

## Address quick table (module-relative)

```
0x31bc320 WebPage primary vtable (slot+0x10=0x3b9420, the decoy)
0x31bc398 WebPage+0x20 IPC::MessageSender vtable
0x7144d0  MessageSender::sendMessage(Encoder&, options)
0x8efa80  messageSenderConnection() -> *(WebProcess+0x20)
0x8feb00  messageSenderDestinationID() -> *(WebPage+0x28)
0x70b210  Connection::sendMessage(Encoder*&, options, ...)
0x70b190  encoder builder + 8-byte sync-request ID append (no conn state)
0x710dc0  Encoder::Encoder(msgID, destID)
0x710e20  Encoder dtor
0x708330  encode WTF::String
0x86ae90  build RefPtr-like from raw ptr (null-safe)
0x71ad10  encode RefPtr/optional (null -> 0xffffffff)
0x325e70  malloc(size)
0xd6260   free(ptr)
0x336e268 WebProcess singleton global
0x31bcd58 / 0x2ee7a0b  CFI vtable-range end / bitmap used by 0x914650
```

## Uncertainty

* `0x86b2c0` call in 0x914650 with unused result: almost certainly
  `WebProcess::singleton()` lazy init, but the source-level reason is unknown.
* Exact meaning of `conn+0x5c` is inferred (pending-sync-reply / waiting state);
  the blocking behavior of 0x70b850 under injected control flow is inferred from
  the hang + sync-message marker (table byte 0xa2).
* 0x70b210's bool convention is asymmetric in the disassembly (0 on normal
  enqueue, 1 on early/wrapped paths; 0x7144d0 returns `sete`). Treat
  "encoder slot zeroed" as the authoritative success signal.
* 0x104640 has no in-module direct callers; it is likely reached through a
  generated dispatch/function-pointer table (not resolved here).
* Message 0x577 body is encoded as String + RefPtr-like; whether the UIProcess
  handler tolerates a null String was not validated on hardware (the null
  RefPtr encoding is valid).
