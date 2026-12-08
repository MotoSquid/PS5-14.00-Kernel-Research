# `WebProcessProxy_PostMessageToRemote` (wire 0x6b2) — 14.00 static audit

Read-only static analysis of `dump/libSceNKWebKit.sprx` (plain ELF, module-relative
VAs, base 0). **File offset = VA + 0x4000** for the text LOAD (VA 0..0x2adc66e)
and for the RW/data LOADs used here (VA 0x3134000..0x336d0b0). The last LOAD
(VA >= 0x33939f0) uses +0x36000 and is not used below.

Target: decide whether wire message **0x6b2** is a usable *UIProcess*
confused-deputy / message-injection primitive on 14.00.

Every claim is tagged **[P]** (proven from bytes / source match) or **[I]**
(inferred, with the reason).

---

## 0. TL;DR — verdict: CLOSED for the UIProcess goal

1. **0x6b2 is `WebProcessProxy::PostMessageToRemote`, and its true signature is**
   **[P]**

   ```
   PostMessageToRemote(WebCore::ProcessIdentifier destinationProcessIdentifier,
                       struct WebCore::FrameIdentifier targetFrame,
                       std::optional<WebCore::SecurityOriginData> targetOrigin,
                       struct WebCore::MessageWithMessagePorts message)
   ```

   The first wire field is a **ProcessIdentifier**, *not* a pageID. The next two
   u64s are a process-qualified `FrameIdentifier`. The “embedded message” is a
   **WebCore serialized JS value (`SerializedScriptValue`) plus transferred
   MessagePorts**, not an IPC frame. It carries no destination, no message name
   and no receiver-class byte.

2. **The UIProcess handler does not re-dispatch an IPC message.** It does **[P]**:

   ```
   processForIdentifier(destinationProcessIdentifier) -> WebProcessProxy*
   WebProcessProxy->send(WebProcess_RemotePostMessage(targetFrame,
                                                      targetOrigin,
                                                      message), 0)
   ```

   That is message **0x6dd**, class **0x8e = WebProcess**, delivered to another
   *WebContent* process. It never touches `WebPageProxy` (class 0x8a) and never
   lets the caller choose an arbitrary IPC name/destination.

3. **The map at `[WebProcessProxy+0x150]` is `m_pageMap` (pageID → WebPageProxy,
   vtable `base+0x31bc240`), but 0x6b2 does not use it.** **[P]** The lookup at
   `0x7c8340` is reached from the **0x6a8 `DidDestroyFrame`** handler (shared
   decode block at `0x52e2d3`/`0x52e397`), not from 0x6b2. The previous note
   (`subagent_uiprocess_handlers.md` §3.5) conflated the two. This is the single
   most important correction in this report.

4. **0x6b2 is a renderer→renderer `postMessage` relay, not a UIProcess
   confused deputy.** On a site-isolated build it is the (later-patched)
   cross-process `event.source`/`event.origin` forgery primitive. On 14.00 site
   isolation is an off-by-default experimental feature, so in practice it is
   either a self-message or a drop. **[P]+[I]**

5. **Operationally the lane is blocked anyway.** 0x6b2 is class 0x90, async,
   flags byte 0, and has **no sync dispatcher**. The only send shape observed to
   return on hardware is `options=1` + wake `0x100000002`, which sets the
   encoder’s sync marker — wrong for class 0x90. `options=0` sends die 4/4;
   `0x70b850` traps at `0x70bcfb`; raw fd 3/6 desyncs. There is no known-safe
   send for 0x6b2. **[P] (bytes) + [P] (hardware log)**

6. **Best next UIProcess lead is not 0x6b2 but its neighbour 0x6a8
   `DidDestroyFrame`**, which genuinely uses `m_pageMap`: wire
   `FrameIdentifier + pageID`, then `page = m_pageMap[pageID];
   page->didDestroyFrame(frameID)`; `WebPageProxy::didDestroyFrame` resolves the
   frame in the **global** `allFrames()` map and calls `frame->disconnect()`
   with **no `frame->page() == this` check**. That is an unauthenticated
   cross-page/cross-process frame-detach (DoS; possible ownership/UAF question
   needs one more audit). Ranked §11.

---

## 1. Address / artefact conventions

* `base = targets.ap - 0x3145ab0` (as used by the existing probe harness).
* All RVAs below are module-relative VAs; **file = VA + 0x4000**, e.g.
  `0x52dac7` → file `0x531ac7`, `0x7c8340` → file `0x7cc340`.
* Wire-ID table is `0x325f5b0`, 16-byte records:
  `+0 u64 relocated name pointer, +8 u8 receiver class, +9 u8 flags`.
  The raw file has zeros at `+0`; the loaded value comes from
  `R_X86_64_RELATIVE` in `.rela.dyn` (VA `0x3457080`).
* Two different page maps exist and must not be mixed up:

  | map | owner | key | value | vtable |
  |---|---|---|---|---|
  | WebContent page map | `*(u64*)(WP+0x78)` where `WP=*(u64*)(base+0x336e268)` | pageID | `WebPage*` | `base+0x31bc320` |
  | UIProcess `WebProcessProxy::m_pageMap` | `*(u64*)(WPP+0x150)` | pageID (WebPageProxyIdentifier) | `WebPageProxy*` | `base+0x31bc240` |
  | UIProcess `allProcessMap()` | global BSS at `0x337e098` | ProcessIdentifier | `WebProcessProxy*` | `base+0x31baf40` |

  (The WebProcess singleton is `base+0x336e268`; `allProcessMap`’s
  `LazyNeverDestroyed` control byte is at `0x337e0a0`; both are in the RW BSS
  LOAD `0x3358000..0x33939e8`.)

---

## 2. Wire-table identity of 0x6b2 — [P]

Record `0x325f5b0 + 0x6b2*16 = 0x32660d0`, file `0x326a0d0`:

```
00000000032660d0  00 00 00 00 00 00 00 00 90 00 00 00 00 00 00 00
```

Relocation:

```
00000000032660d0  0000000000000008 R_X86_64_RELATIVE  2f60d1a
```

String at VA `0x2f60d1a`:

```
...osition\0WebProcessProxy_PostMessageToRemote\0WebProcess_RegisterU...
```

So:

* name = `WebProcessProxy_PostMessageToRemote`
* receiver class = `0x90` (WebProcessProxy)
* flags = `0x00` (normal, **not** synchronous)

Dispatch: `WebProcessProxy::didReceiveMessage` entry `0x52d4f0`, which does
`mov r15,rdi` (this = WebProcessProxy) then
`movzx eax,[rdx+0x32]; add eax,-0x6a5; cmp eax,0x13; ja fail;`
table base `0x30218c0`. Index `0x6b2-0x6a5 = 0xd` → **`0x52dac7`** (file
`0x531ac7`). Cross-checked all 20 table entries:

```
idx 13 msg 0x6b2 -> 0x52dac7
```

### 2.1 Why the earlier “0x6b2 reads target pageID + embedded message” was wrong

The previous note inferred the body from this handler in isolation. The correct
way is to decode the **sender**, which is present in the same module on the
WebContent side. The sender at `0x8ea060` (file `0x8ee060`) is the ground truth
for the body; the receiver at `0x52dac7` matches it exactly. See §3 and §4.

---

## 3. Sender — exact wire body [P]

WebContent-side sender `0x8ea060`; the message ID is written at `0x8ea0d5`
(`be b2 06 00 00` = `mov esi,0x6b2`) and destID `0` (`xor edx,edx`). Relevant
slice (file `0x8ee0c8`):

```
008ea0c8  bf 40 02 00 00        mov  edi,0x240
008ea0cd  e8 9e bd a3 ff        call 0x325e70          ; Encoder alloc
008ea0d5  be b2 06 00 00        mov  esi,0x6b2
008ea0da  31 d2                 xor  edx,edx           ; destID = 0
008ea0df  e8 dc 6c e2 ff        call 0x710dc0          ; Encoder(enc,msgID,destID)
008ea0f5  e8 26 73 e2 ff        call 0x711420          ; write ptr(enc,8,8)
008ea107  4c 89 28              mov  [rax],r13         ; u64 #1
008ea10a  e8 11 73 e2 ff        call 0x711420          ; write ptr(enc,8,8)
008ea120  48 89 08              mov  [rax],rcx         ; u64 #2  ([rbp-0x48] = rdx arg)
008ea123  e8 f8 72 e2 ff        call 0x711420          ; write ptr(enc,8,8)
008ea139  48 89 08              mov  [rax],rcx         ; u64 #3  ([rbp-0x50] = rcx arg)
008ea141  e8 da 72 e2 ff        call 0x711420          ; write ptr(enc,1,1)
008ea14b  c6 00 01              mov  byte [rax],1      ; optional has_value (or 0 at 0x8ea166)
008ea15f  e8 fc ce cd ff        call 0x5c7060          ; optional<SecurityOriginData> body
008ea174  e8 37 c1 cb ff        call 0x5a62b0          ; MessageWithMessagePorts
```

Caller-side C++ (WebKit-7616 branch, which is what 14.00 matches), from
`Source/WebKit/UIProcess/WebProcessProxy.messages.in`:

```
PostMessageToRemote(WebCore::ProcessIdentifier processIdentifier,
                    struct WebCore::FrameIdentifier identifier,
                    std::optional<WebCore::SecurityOriginData> target,
                    struct WebCore::MessageWithMessagePorts message)
```

and `Source/WebKit/UIProcess/WebProcessProxy.cpp`:

```cpp
void WebProcessProxy::postMessageToRemote(WebCore::ProcessIdentifier destinationProcessIdentifier,
                                          WebCore::FrameIdentifier identifier,
                                          std::optional<WebCore::SecurityOriginData> target,
                                          const WebCore::MessageWithMessagePorts& message)
{
    auto webProcessProxy = processForIdentifier(destinationProcessIdentifier);
    if (webProcessProxy)
        webProcessProxy->send(Messages::WebProcess::RemotePostMessage(identifier, target, message), 0);
}
```

(The newer `WebKit-7617` source dropped the explicit ProcessIdentifier and uses
`WebFrameProxy::webFrame(identifier)`; 14.00 matches the **7616** shape. This is
proven by the binary: 3 u64s before the optional and the `processForIdentifier`
lookup, exactly §4/§6.)

**Wire body (all naturally 8-aligned by `0x711420(...,8,8)`):**

| # | field | size | notes |
|---|---|---|---|
| 1 | `ProcessIdentifier destinationProcessIdentifier` | u64 | must be valid (see §4) |
| 2 | `FrameIdentifier.identifier` (object half) | u64 | must be valid |
| 3 | `FrameIdentifier.processIdentifier` | u64 | must be valid |
| 4 | `optional<SecurityOriginData>::has_value` | u8 | 0 or 1 |
| 5 | `SecurityOriginData` (if 4==1) | var | own variant byte + `String` scheme/host, optional u16 port (`0x5c7060`) |
| 6 | `MessageWithMessagePorts` | var | see §3.1 |

There is **no embedded IPC header, class byte, message name, or destination**
in the payload. Fields 2/3 determine the target frame; field 1 determines the
target process.

### 3.1 `MessageWithMessagePorts` framing [P]

`0x5a62b0(enc, struct)` (file `0x5aa2b0`):

1. `0x721dd0(enc, struct)` encodes the `RefPtr<SerializedScriptValue>` at
   `struct+0`:
   * `u8 hasValue`
   * if 1: `0x711420(enc,8,8)` → `u64 size`, then
     `0x711420(enc,1,size)` + `memcpy` (`0x2adc580`) of the raw serialized JS
     bytes, then `u8 hasBlobURLs`; if 1: `u64 count` + `count * 0x38`-byte blob
     URL records (see `0x721ea0..0x721f51`).
2. `u64 portCount` (from `struct+0x14`), then for each port four u64s (0x20-byte
   `TransferredMessagePort` record; `0x5a6300..0x5a636a`).

The decoder `0x5a6380`/`0x721f60` mirrors this. The `SerializedScriptValue`
payload is **arbitrary attacker bytes carried verbatim**; the destination
process deserializes it when it dispatches the `MessageEvent`.

---

## 4. Receiver decode at `0x52dac7` — [P]

Flow (file `0x531ac7`):

```
52dac7  mov rdi,[rdx+8]      ; decoder cursor
52dacb  mov rcx,[rdx+0x10]   ; decoder end
52dacf  mov rax,[rdx]        ; decoder start
...     align8(cursor); bounds-check 8; [rdx+8] = cursor+8
52e139  mov r14,[rdi]        ; u64 #1  (destinationProcessIdentifier)
52e149  lea rdi,[r14-1]
52e14d  cmp rdi,-3
52e151  ja  fail             ; reject 0 and -1
...
52e33a  mov r11,[rsi]        ; u64 #2  (FrameIdentifier object)
52e34a..52e352               ; same !=0 / != -1 check
...
52e40c  mov r8,[rdi]         ; u64 #3  (FrameIdentifier processIdentifier)
52e41c..52e424               ; same check
52e42a..52e460               ; read u8 variant (r12b), accept only 0 or 1
52e466  save #2 -> [rbp-0x170], #3 -> [rbp-0x160]
52e474  test r12b
52e477  je  0x52e95f         ; variant 0: no origin
52e47d  call 0x5a7410        ; variant 1: decode optional<SecurityOriginData>
...
52ec40  call 0x5a6380        ; decode MessageWithMessagePorts
52ec86  mov rsi,r14          ; rsi = u64 #1 (destinationProcessIdentifier)
52ef1e  lea r8,[rbp-0x60]    ; &message
52ef22  lea r9,[rbp-0x140]   ; &origin
52ef29  mov rdi,r15          ; this = WebProcessProxy*
52ef2c  mov rdx,r10          ; u64 #2
52ef2f  call 0x407330        ; -> 0x7c9040 (postMessageToRemote body)
```

Notes:

* All three u64s are validated only for `!= 0` and `!= 0xffffffffffffffff`
  (the `lea x-1; cmp -3; ja` idiom). There is **no** check that field 1 belongs
  to the sender, that fields 2/3 form a real frame, or that the frame is in the
  destination process.
* The handler has **no `int3`/assert** on any success/failure path. The `ud2`
  sites in this region are CFI failures in the generic map/value checks
  (`0x7c84ea`, `0x7c84ec`, `0x7c84ee`, `0x7c84f0`), not message asserts.
* The earlier note’s “`0x6b2` calls `0x40c6d0`→`0x7c8340`” is false. The call at
  `0x52e402` is in the **shared decode block** entered at `0x52e2d3`/`0x52e397`
  from the 0x6a8 handler (see §7). The 0x6b2 flow above never reaches it.

---

## 5. What the UIProcess does — `0x407330` → `0x7c9040` — [P]

`0x407330` is a thunk `jmp 0x7c9040` (file `0x7cd040`). `0x7c9040` implements
`WebProcessProxy::postMessageToRemote`:

```
7c9040  ... save rdx (#2) -> r14, r8 (message) -> r15, r9 (origin) -> r13, rcx (#3)
7c9058  [rbp-0x68] = rcx        ; #3
7c9060  r13 = r9                ; &origin
7c9063  r15 = r8                ; &message
7c9066  r14 = rdx               ; #2
7c9071  call 0x7b2470           ; processForIdentifier(rsi = #1)
7c9076  rbx = [rbp-0x58]        ; RefPtr<WebProcessProxy> or null
7c907a  test rbx,rbx
7c907d  je  return              ; unknown ProcessIdentifier -> silently drop
...
7c90b0  edi = 0x240
7c90b5  call 0x325e70           ; Encoder alloc
7c90bd  esi = 0x6dd             ; WebProcess_RemotePostMessage
7c90c2  edx = 0
7c90c7  call 0x710dc0
7c90dd  call 0x711420(enc,8,8); [rax] = r14   ; FrameIdentifier object
7c90f2  call 0x711420(enc,8,8); [rax] = #3     ; FrameIdentifier process
7c9110  call 0x711420(enc,1,1); [rax] = has_origin
7c912e  call 0x5c7060(enc,&origin) if present
7c913f  call 0x5a62b0(enc,&message)
7c9166..7c917d: send via the process's MessageSender path (0x730d30)
7c91f3  lock dec [rbx+8]        ; release the process ref
```

The send target is the **WebProcessProxy returned by `processForIdentifier`**,
and the emitted message is **0x6dd** (class 0x8e WebProcess). Proof of 0x6dd:

* `0x7c90bd` `mov esi,0x6dd`.
* Table slot `0x325f5b0 + 0x6dd*16 = 0x3266380`, relocation
  `R_X86_64_RELATIVE 2fa4c97`; string `0x2fa4c97` =
  `WebProcess_RemotePostMessage`.
* Class byte at `+8` = `0x8e` (WebProcess), flags 0.

The 0x6dd receiver is the WebProcess dispatcher:
`0x53fd82` (`movzx eax,[rdx+0x32]; add eax,-0x6b9; cmp eax,0x40`), table
`0x3021a4c`; index `0x6dd-0x6b9 = 0x24` → `0x53ffdf` → tail-jump `0x545790`,
which decodes exactly two u64s + u8 optional + `SecurityOriginData` +
`MessageWithMessagePorts` (`0x545807`/`0x545865`/`0x5458cb`/`0x545933`) and
calls `0x409bb0` (the local `WebProcess::remotePostMessage`), which dispatches
the `message` event in the destination frame. That receiver validates only the
two frame u64s and the payload; it has no notion of the sender page/process.

So the *entire* UIProcess job for 0x6b2 is: decode, look up a WebProcessProxy by
PID, re-encode a fixed message, send it. It never calls a WebPageProxy, never
selects a message name/class from the payload, and never deserializes the
`SerializedScriptValue` (it only copies it).

---

## 6. `processForIdentifier` (`0x7b2470`) — [P]

`0x7b2470` (file `0x7b6470`) is `WebProcessProxy::processForIdentifier`:

```
7b2477  movzx eax,[rip+0x2bbbc22]   ; LazyNeverDestroyed init flag @0x337e0a0
7b2486  mov rax,[rip+0x2bbbc0b]     ; map table @0x337e098 (allProcessMap)
7b2496  mov rdx,rsi                 ; key = rsi (single u64)
7b2499  mov ecx,[rax-8]             ; mask
7b249c..7b24e9                       ; WTF IntHash for u64
7b24f5  cmp [rax+bucket*16], rsi    ; key compare
7b2535  mov rax,[rax+bucket*16+8]   ; value
7b253f  lock inc [rax]              ; upgrade/ref
7b2542  mov rcx,[rax+8]
7b254b  lea rdx,[rip+0x2a0beae]     ; =0x31be400, CFI range end
7b2552  sub rdx,[rcx]; ror 3; cmp 0x860; bitmap test
7b2577  lea rsi,[rip+0x2a089c2]     ; =0x31baf40
7b257e  cmp [rcx-0x18],rsi          ; WebProcessProxy vtable
...
7b25b2  add rcx,-0x18
```

`0x31baf40` is the **WebProcessProxy vtable**: its slot `0x31baf98` relocates to
`0x7c7ad0`, whose body references
`Source/WebKit\UIProcess/WebProcessProxy.cpp` and
`virtual void WebKit::WebProcessProxy::didFinishLaunching(...)`.
`0x7c9040` then re-checks the process’s vtable against the AuxiliaryProcessProxy
range ending at `0x31bb140` (`0x7c9083..0x7c90aa`), and `lock dec [rbx+8]` at
`0x7c91f3` releases the intrusive ref. Everything is consistent with
`processForIdentifier(ProcessIdentifier) -> RefPtr<WebProcessProxy>`.

**Consequence:** field 1 can only select one of the **WebContent** process
proxies already in `allProcessMap()`. It cannot select the UIProcess, GPU,
Network, or an arbitrary object; an unknown/invalid value makes the handler
return at `0x7c907d`.

---

## 7. `[WebProcessProxy+0x150]` — identity and correct owner — [P]

`0x7c8340` (file `0x7cc340`):

```
7c834b  mov rax,[rdi+0x150]       ; m_pageMap table
7c835e  mov edi,[rax-8]           ; mask
7c835b..7c83ae                     ; WTF IntHash for rcx
7c83bb  cmp [rax+bucket*16], rcx  ; key = pageID
7c83f6  mov rdi,[rax+bucket*16+8] ; value = WebPageProxy*
7c8400  lock inc [rdi]            ; ref
7c8403  r14 = [rdi+8]
7c840c  lea rax,[rip+0x29f5fed]   ; =0x31bc240
7c8413  sub rax,[r14]
7c8416  ror rax,3
7c841a  cmp rax,0x860
7c8426..7c8431: bitmap test
7c8437  lea rax,[rip+0x29f3e02]   ; =0x31bc240
7c843e  cmp [r14-0x10],rax
7c8442  jne ud2
7c8448  lock inc [r14-8]
7c844d  rbx = r14-0x10
7c8451  lock dec [rdi]
7c846b  mov rdi,rbx
7c846e  call 0x77a8b0
```

* Key: a single u64 = **pageID** (WebPageProxyIdentifier).
* Value: a ref-counted handle to **`WebPageProxy`**; its vtable at
  `base+0x31bc240` is checked exactly (`0x7c843e`).
* `0x77a8b0` re-checks `[page] == 0x31bc240` (`0x77a8d2..0x77a8dd`) and then:
  `0x753720(frameID)` → frame; `[page+0xd0]` (the page’s process) →
  `0x7ac660` → automation/website-data path → `0x7f1350`; finally
  `0x7554c0(frame)` if a frame was returned. **It never compares the frame’s
  page to `this`.**

### 7.1 It is **not** reached from 0x6b2 [P]

Control-flow trace:

* 0x6b2 (`0x52dac7`) → `0x52e139` → `0x52e33a` → `0x52e40c` → variant/origin
  → `0x52ec40` → `0x52ef2f` → `0x407330`. No `0x52e2d3`, no `0x52e397`, no
  `0x40c6d0`.
* The `0x40c6d0` call at `0x52e402` belongs to the block entered at `0x52e397`,
  reached from `0x52e2d3`, reached from `0x52de43`, reached from `0x52ddee`,
  reached from `0x52d9f0` — which is inside the **0x6a8 `DidDestroyFrame`**
  handler (`0x52d9a7..0x52da24`; table entry 0x6a8 → `0x52d9a7`).

### 7.2 0x6a8 `DidDestroyFrame` — actual body and semantics

Wire (7616 source): `DidDestroyFrame(WebCore::FrameIdentifier frameID,
WebKit::WebPageProxyIdentifier pageID)`.

Binary decode:

```
52d9a7..52d9f0   read u64 #1 (FrameIdentifier object)  -> 0x52ddee
52ddee           mov rsi,[rsi]; validate !=0 / != -1
52de31..52de43   read u64 #2 (FrameIdentifier process) -> 0x52e2d3
52e2d3           mov rax,[rax]; validate
52e32c..52e397   read u64 #3 (pageID) -> 0x52e397
52e397           mov rcx,[r8]; validate
52e3fc           mov rdi,r15 (WebProcessProxy*)
52e402           call 0x40c6d0   ; -> 0x7c8340 m_pageMap[pageID]
```

Then `0x77a8b0(WebPageProxy*)`, and in source:

```cpp
void WebPageProxy::didDestroyFrame(FrameIdentifier frameID)
{
    ASSERT(WebFrameProxyMap::isValidKey(frameID));
    auto* frame = WebFrameProxy::webFrame(frameID);   // global allFrames()
    ...
    if (frame)
        frame->disconnect();                          // only removes from parent's m_childFrames
}
```

`WebFrameProxy::disconnect()` is:

```cpp
void WebFrameProxy::disconnect()
{
    if (m_parentFrame)
        m_parentFrame->m_childFrames.remove(*this);
}
```

**No `frame->page() == this`, no sender/page association check.** The pageID
only chooses which `WebPageProxy`’s `process()` is used for the automation
callback; `frame->disconnect()` operates on the frame’s real parent. This is a
cross-page/cross-process **frame-detach** primitive, not arbitrary message
injection. Its exploitability depends on whether detaching a frame that the
victim process still references creates a dangling `WebFrameProxy`/frame-tree
entry; that is the next thing to audit (see §11).

The previous note’s §3.5 attributed this map/call to 0x6b2 and §3.6 attributed
0x6a8 to `0x7cc790`. Both are incorrect; `0x7cc790` is not on this path.

---

## 8. Is 0x6b2 a UIProcess confused deputy? — **No**

| requirement for a UIProcess message-injection primitive | 0x6b2 |
|---|---|
| caller chooses an arbitrary IPC message name | **No** — the name is hard-coded 0x6dd |
| caller chooses an arbitrary receiver class | **No** — 0x8e (WebProcess) hard-coded |
| caller chooses an arbitrary destination object in UIProcess | **No** — only a WebProcessProxy by PID |
| payload is an IPC frame that the UIProcess re-dispatches | **No** — payload is a WebCore `SerializedScriptValue` + ports |
| reaches `WebPageProxy` / UIProcess client code | **No** |
| UIProcess parses attacker data | Yes — the standard decoders (`0x5a7410`, `0x5a6380`, `0x5c6c20`, `0x721f60`), but no re-dispatch |

What it *does* do is a **renderer→renderer** relay: the UIProcess becomes a
confused deputy that lets WebContent A make WebContent B dispatch a `MessageEvent`
with attacker-chosen `source` frame, `origin` and serialized body. On a
site-isolated build this is the cross-origin `event.source`/`event.origin`
forgery later fixed with `MESSAGE_CHECK`s (WebKit commit 12024828ce,
2026-W39). On 14.00:

* Site isolation is an off-by-default experimental feature (`SiteIsolationEnabled`
  string at VA `0x2f92ac7`); the 7616 branch gates the modern WebPageProxy
  variant on it and the old WebProcessProxy variant is the one present here.
* Without remote frames there is no second WebContent process to target; field 1
  can at best name the sender’s own process, in which case the “attack” is a
  local `postMessage` the sender could already perform.
* Even with site isolation, the effect is confined to WebContent (JS-engine
  deserialization in the destination renderer + forged origin), not a UIProcess
  escape.

This is a real but different bug class. It is **not** the UIProcess primitive
the probe program is looking for.

---

## 9. Send-path blockers (static + hardware)

0x6b2 is class 0x90, async, flags 0. There is **no sync dispatcher** for class
0x90 in the wire table (`flags` byte = 0); the `0x52d4f0` dispatcher is normal
only. Therefore:

* `options=1` (which calls `0x710ee0(enc,1)` and sets wire flag bit0) is
  semantically wrong for 0x6b2. This is the same mistake that wedged the UI for
  0x6a3 in runs 1457/1459.
* `options=0`/flags=0 is the semantically correct async shape, but hardware
  showed 4/4 renderer deaths at the send (`probe516` runs 1460/1462/1464/1466-
  1469). The sync audit (`subagent_sync_9a0.md`) proved there is no
  options=0-specific non-returning branch in `0x70b210`; the deaths are
  lock/futex/wake-path/queue-state, not the message.
* `0x70b850` is unusable: it traps at `0x70bcfb` (`int3; ud2`) when
  `conn+0xfc == 0`. 0x6b2 has no sync handler anyway.
* `0x70b190` appends an 8-byte sync-request ID to the body and sets the sync
  flag; it would corrupt the 0x6b2 decode.
* Raw fd 3/6 writes desync the connection (run 1491 hang).

So the only returning shape (`options=1` + `0x100000002`) is the one that is
wrong for this class, and the correct shape (`options=0`) does not return. The
0x6b2 lane is **operationally blocked before its semantics even matter**.

Other blockers:

* **CFI:** every hop is CFI-checked (`0x7b254b..0x7b257e`, `0x7c9083..0x7c90aa`,
  `0x7c840c..0x7c8442`). A corrupted map value yields `ud2`, not a controlled
  call. The attacker does not control the map, so this is a robustness property,
  not a bypass.
* **Map lock:** `allProcessMap`/`m_pageMap` are main-thread-only `WTF::HashMap`s
  (the source asserts `isMainThread`); `0x7b2470`/`0x7c8340` take no explicit
  lock. No lock-ordering primitive.
* **Target validation:** only `!=0`/`!=-1`; no sender/page/frame association
  check. A nonexistent PID returns null and drops silently. A frame ID that does
  not exist in the destination process makes `WebProcess::remotePostMessage`
  drop. There is no crash on invalid input.
* **Outer assert:** none; 0x6b2’s handler returns on decode failure. The assert
  is only in `0x70b850`, which 0x6b2 does not use.

---

## 10. Corrected minimal probe (if a safe async send is ever found)

The task’s original probe shape (`target = pageID`, arbitrary embedded IPC) is
not applicable. The corrected shape is:

```
enc = 0x325e70(0x240)
0x710dc0(enc, 0x6b2, 0)                  ; class 0x90, destID 0

; u64 #1: destination ProcessIdentifier (NOT pageID)
p = 0x711420(enc, 8, 8); *(u64*)p = destPID

; u64 #2/#3: process-qualified FrameIdentifier
p = 0x711420(enc, 8, 8); *(u64*)p = frameObject
p = 0x711420(enc, 8, 8); *(u64*)p = frameProcess

; optional<SecurityOriginData>
p = 0x711420(enc, 1, 1); *p = 0          ; nullopt (or 1 + 0x5c7060)

; MessageWithMessagePorts, hand-encoded minimal form:
p = 0x711420(enc, 1, 1); *p = 1          ; SSV present
p = 0x711420(enc, 8, 8); *(u64*)p = N    ; SSV size
p = 0x711420(enc, N, 1); memcpy(p, ssv, N)
p = 0x711420(enc, 1, 1); *p = 0          ; no blob URLs
p = 0x711420(enc, 8, 8); *(u64*)p = 0    ; zero transferred ports
```

For a *self-target* smoke test, set `destPID` and `frameProcess` to the sender’s
own `ProcessIdentifier` (from `WebCore::Process::identifier()` or the main
frame’s `FrameIdentifier.processIdentifier`) and `frameObject` to the main
frame’s object ID (small, generated from a per-process counter). Expected
observable: a `message` event on the page with `event.data === null` and
`event.origin === "null"` (or the chosen origin), i.e. the UIProcess did decode
and forward. It proves the wire shape but **not** a security impact.

**Recommendation: do not run it on hardware.** The send primitive is not known
to return safely for class 0x90; the likely outcomes are the same renderer death
as `options=0` or a UI wedge from the sync marker, with no new information.

A *negative* probe (destination PID = `0xdead0001`) would exercise the decode
and `processForIdentifier`-null path, but it still requires the risky send, so
it adds nothing.

---

## 11. If 0x6b2 is closed — next UIProcess handlers, ranked

The prior note’s ranking was 0x6a3 → 0x55a → 0x59c → 0x9a0 → 0x6b2 → 0x6b8/0x6b0.
Dropping 0x6b2 and promoting the new 0x6a8 finding:

1. **0x6a8 `DidDestroyFrame` — top semantic lead (new).**
   `FrameIdentifier + pageID` → `m_pageMap[pageID]` → `WebPageProxy` →
   `WebFrameProxy::webFrame(frameID)` (global `allFrames()`) →
   `frame->disconnect()`. No check that the frame belongs to that page or that
   the sender owns it. Cross-page/cross-process frame detach; audit
   `WebFrameProxy::disconnect` / `m_childFrames` ref ownership for a dangling
   frame or frame-tree UAF. Send blocker is the same 0x70b210 issue.
2. **0x55a `DidGetImageForFindMatch`** — `ShareableBitmap`/`SharedMemory::Handle`
   decode + `close(fd)`; strongest *memory-safety* lead (OOB/stride question in
   `0x583830`/`0x717940`, raw fd provenance). Prior probe stalled at send.
3. **0x59c `SetCursor`** — same bitmap/`WebCursor` path (`0x720a90`/`0x720c50`);
   no CSS needed.
4. **0x6b8 `UpdateBackForwardItem`** — large struct decoder `0x524140`; not
   audited in depth; no fd.
5. **0x6b0 `GetNotifications`** — `URL`/`String` decode + sync reply
   `Vector<NotificationData>`; deserializer + reply surface.
6. **0x6a3 `HandleMessage`** — highest reachability (native bridge) but the
   only observed effect is the `options=1` UI wedge; no memory primitive.
7. **0x6b3/0x6b4 `SetAppBadge`/`SetClientBadge`** — pageID → WebPageProxy →
   badge client; low memory-safety value.
8. **0x9a0 `HandleSynchronousMessage`** — sync lane closed at `0x70bcfb`.

The 0x6a8 lead is more aligned with the stated goal (UIProcess confused deputy)
than the bitmap/fd leads, so it should be audited first even though its send
primitive is equally blocked.

---

## 12. Appendix — key RVA / file-offset table

| item | RVA | file |
|---|---|---|
| wire table base | `0x325f5b0` | `0x32635b0` |
| 0x6b2 table slot | `0x32660d0` | `0x326a0d0` |
| 0x6b2 name string | `0x2f60d1a` | `0x2f64d1a` |
| 0x6dd table slot | `0x3266380` | `0x326a380` |
| 0x6dd name string | `0x2fa4c97` | `0x2fa8c97` |
| WP dispatcher entry | `0x52d4f0` | `0x5314f0` |
| 0x6b2 handler | `0x52dac7` | `0x531ac7` |
| u64 #1 read / validate | `0x52e139` / `0x52e149` | `0x532139` / `0x532149` |
| u64 #2 read / validate | `0x52e33a` / `0x52e34a` | `0x53233a` / `0x53234a` |
| u64 #3 read / validate | `0x52e40c` / `0x52e41c` | `0x53240c` / `0x53241c` |
| variant byte | `0x52e42a..0x52e460` | `0x53242a` |
| optional decoder | `0x5a7410` | `0x5ab410` |
| message decoder | `0x5a6380` | `0x5aa380` |
| 0x6b2 final call | `0x52ef2f` | `0x532f2f` |
| forwarder thunk | `0x407330` | `0x40b330` |
| forwarder body | `0x7c9040` | `0x7cd040` |
| 0x6dd encoder | `0x7c90b0..0x7c913f` | `0x7cd0b0` |
| processForIdentifier | `0x7b2470` | `0x7b6470` |
| allProcessMap table | `0x337e098` | BSS (zero) |
| allProcessMap init flag | `0x337e0a0` | BSS |
| WebProcessProxy vtable | `0x31baf40` | `0x31bef40` |
| WebPageProxy vtable | `0x31bc240` | `0x31c0240` |
| WebPage (content) vtable | `0x31bc320` | `0x31c0320` |
| m_pageMap lookup | `0x7c8340` | `0x7cc340` |
| 0x6a8 handler | `0x52d9a7` | `0x5319a7` |
| 0x6a8 map call | `0x52e402` | `0x532402` |
| WebPageProxy::didDestroyFrame | `0x77a8b0` | `0x77e8b0` |
| WebContent 0x6b2 sender | `0x8ea060` | `0x8ee060` |
| SSV encoder | `0x721dd0` | `0x725dd0` |
| MessageWithMessagePorts encoder | `0x5a62b0` | `0x5aa2b0` |
| 0x6dd receiver dispatcher | `0x53fd82` | `0x543d82` |
| 0x6dd receiver body | `0x545790` | `0x549790` |

### 12.1 Selected raw bytes

0x6b2 header/tail (handler):
```
52dac7  48 8b 7a 08   mov rdi,[rdx+8]
52dacb  48 8b 4a 10   mov rcx,[rdx+0x10]
52dacf  48 8b 02      mov rax,[rdx]
...
52ef29  4c 89 ff      mov rdi,r15
52ef2c  4c 89 d2      mov rdx,r10
52ef2f  e8 fc 83 ed ff call 0x407330
```

0x6b2 sender:
```
8ea0d5  be b2 06 00 00   mov esi,0x6b2
8ea0da  31 d2            xor edx,edx
8ea0df  e8 dc 6c e2 ff   call 0x710dc0
8ea0f5  e8 26 73 e2 ff   call 0x711420  ; 8/8
8ea107  4c 89 28         mov [rax],r13
8ea10a  e8 11 73 e2 ff   call 0x711420  ; 8/8
8ea120  48 89 08         mov [rax],rcx
8ea123  e8 f8 72 e2 ff   call 0x711420  ; 8/8
8ea139  48 89 08         mov [rax],rcx
8ea141  e8 da 72 e2 ff   call 0x711420  ; 1/1
8ea14b  c6 00 01         mov byte [rax],1
8ea15f  e8 fc ce cd ff   call 0x5c7060
8ea174  e8 37 c1 cb ff   call 0x5a62b0
```

0x6dd forwarder:
```
7c90bd  be dd 06 00 00   mov esi,0x6dd
7c90c2  31 d2            xor edx,edx
7c90c7  e8 f4 7c f4 ff   call 0x710dc0
7c90dd  e8 3e 83 f4 ff   call 0x711420  ; 8/8
7c90ef  4c 89 30         mov [rax],r14
7c90f2  e8 29 83 f4 ff   call 0x711420  ; 8/8
7c9108  48 89 08         mov [rax],rcx
7c9110  e8 0b 83 f4 ff   call 0x711420  ; 1/1
7c913f  e8 6c d1 dd ff   call 0x5a62b0
```

### 12.2 Source citations

* `Source/WebKit/UIProcess/WebProcessProxy.messages.in`
  (WebKit-7616.1.27.211.1):
  `PostMessageToRemote(WebCore::ProcessIdentifier processIdentifier,
  struct WebCore::FrameIdentifier identifier,
  std::optional<WebCore::SecurityOriginData> target,
  struct WebCore::MessageWithMessagePorts message)`
* `Source/WebKit/UIProcess/WebProcessProxy.cpp` (same tag):
  `postMessageToRemote(...) { auto webProcessProxy =
  processForIdentifier(destinationProcessIdentifier); if (webProcessProxy)
  webProcessProxy->send(Messages::WebProcess::RemotePostMessage(identifier,
  target, message), 0); }`
* `Source/WebKit/UIProcess/WebPageProxy.cpp` (same tag):
  `didDestroyFrame(FrameIdentifier frameID) { auto* frame =
  WebFrameProxy::webFrame(frameID); ... if (frame) frame->disconnect(); }`
* `Source/WebKit/UIProcess/WebFrameProxy.cpp` (same tag): global
  `allFrames()` map; `disconnect()` only removes from `m_parentFrame->m_childFrames`.
* `Source/WebKit/UIProcess/WebProcessProxy.messages.in` (WebKit-7617.2.1)
  shows the later refactor to `FrameIdentifier` only (no ProcessIdentifier);
  this is why the 7617 source alone does **not** match the binary.
* WebKit commit 12024828ce (2026-W39): adds the missing `MESSAGE_CHECK`s to
  `WebPageProxy::postMessageToRemote` / `focusRemoteFrame` and
  `WebPage::remotePostMessage`; describes the exact forged-source/origin bug
  that 0x6b2 exposes on a site-isolated build.

---

## 13. Open questions / caveats

1. **[I]** 14.00 site isolation is off. The `SiteIsolationEnabled` preference
   string exists (`0x2f92ac7`) but the default is not statically resolved here;
   the 2023-era WebKit/PS5 build strongly suggests off. If it is on, 0x6b2 is a
   cross-origin `event.source`/`event.origin` forgery primitive (a real bug,
   but a WebContent-to-WebContent one).
2. **[I]** The exact class owning the WebContent sender vtable `0x31827f0`
   (first virtual `0x8ea060`) was not named; it is a WebProcess-side registry
   that sends via `WebProcess::singleton()`. Not needed for the verdict.
3. **[I]** `WebPageProxy::didDestroyFrame`’s `frame->disconnect()` is only a
   parent-child unlink in 7616; whether a mismatched pageID can turn it into a
   dangling `WebFrameProxy`/frame-tree UAF depends on `m_childFrames` ref
   ownership and on later messages that still reference the detached frame.
   This is the recommended next static audit.
4. **[P]** All 0x6b2 decode/forward paths above were checked against the actual
   bytes; the 7616 C++ signature matches the three-u64 decode and the
   `processForIdentifier` + `0x6dd` forwarder exactly, which is strong evidence
   the firmware is built from that branch (or a very close relative).

---

*End of report.*
