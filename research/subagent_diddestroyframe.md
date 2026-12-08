# `WebProcessProxy_DidDestroyFrame` (wire 0x6a8) — 14.00 static audit

Read-only static analysis of `dump/libSceNKWebKit.sprx` (14.00, plain ELF,
module-relative VAs, base 0). No hardware was used for this report.

**File offset convention (verified against the program headers):**
`file = VA + 0x4000` for the text LOAD (`VA 0..0x2adc66e`), the RO LOAD
(`VA 0x2ae0000`), the RW LOAD (`VA 0x3134000..0x336d0b0`), and the BSS LOAD
(`VA 0x3358000..0x33939e8`). The final LOAD (`VA >= 0x33939f0`) is not used
below. Example: `0x52d9a7 -> 0x5319a7`, `0x7c8340 -> 0x7cc340`,
`0x3266030 -> 0x326a030`.

Every claim is tagged **[P]** (proven from bytes / matching source) or **[I]**
(inferred, with the reason). The WebKit source baseline is
`WebKit-7616.1.27.211.1`, which the previous 0x6b2 audit established as the
matching branch; the binary decode below agrees with it instruction-for-
instruction.

---

## 0. TL;DR — verdict

1. **0x6a8 is `WebProcessProxy::DidDestroyFrame(FrameIdentifier frameID,
   WebPageProxyIdentifier pageID)`.** The wire body is exactly **three u64s**,
   in this order **[P]**:

   ```
   #1  frameID.object()            (u64)   ; attacker-chosen
   #2  frameID.processIdentifier() (u64)   ; attacker-chosen
   #3  pageID                     (u64)   ; attacker-chosen
   ```

   All three are validated only against `0` and `0xffffffffffffffff`. There is no
   check that the frame belongs to the named page, no check that the frame's
   `processIdentifier` is the sender's process, and no sender authentication.
   The `pageID` only selects a `WebPageProxy` from
   `WebProcessProxy::m_pageMap`; it is **not** compared with the frame's page.

2. **The handler genuinely detaches an arbitrary frame from its parent.** The
   path is `0x52d9a7 -> 0x52d9f0/0x52ddee -> 0x52e2d3 -> 0x52e397 ->
   0x52e402 -> 0x40c6d0 -> 0x7c8340 -> 0x77a8b0 -> 0x753720 ->
   0x7554c0`. `0x7554c0` is `WebFrameProxy::disconnect()` and only does
   `m_parentFrame->m_childFrames.remove(*this)`. **[P]**

3. **It is not a memory-safety/UAF primitive.** `WebFrameProxy` is
   reference-counted; the parent link is a `WeakPtr`; the child set is
   `ListHashSet<Ref<WebFrameProxy>>`; `disconnect()` takes a temporary `Ref`
   to `this` before unlinking, so the object cannot be freed during the list
   removal; the destructor removes the raw `allFrames()` entry. No persistent
   raw `WebFrameProxy*` holder was found: `WebPageProxy`'s
   `m_mainFrame`/`m_openerFrame`/`m_focusedFrame` are `RefPtr`; the provisional
   and suspended page main-frame handles are `RefPtr`/`Ref`. The only raw map
   is `allFrames()`, and it is cleaned on destruction. The real impact is
   **cross-page/cross-process subframe detach**, frame-tree/logic corruption,
   and later null-deref / `MESSAGE_CHECK` / page-connection termination — i.e.
   **DoS/logic only**. Main frames are **not** detachable (`m_parentFrame` is
   null, so `disconnect()` is a no-op). **[P] + [I]**

4. **Targets are reachable in practice.** `FrameIdentifier` is
   `ProcessQualified<ObjectIdentifier<FrameIdentifierType>>`. The object half
   comes from a **process-global monotonic counter**
   (`ObjectIdentifierMainThreadAccessTraits::generateIdentifierInternal`,
   `static uint64_t current; return ++current;`), shared with other main-thread
   identifier types in that WebContent process. With site isolation off
   **[I]**, one WebContent process hosts multiple pages and its
   `m_frameMap` `[WebProcess+0xd0]` contains every frame (object, process) for
   all of them. A WebContent ROP payload can enumerate that map or simply
   guess the small sequential IDs. The `pageID` can be the attacker's **own**
   `WebPageProxyIdentifier`; it need not match the victim frame. Cross-process
   targets additionally need another process's `ProcessIdentifier`, which is
   small and brute-forceable because invalid keys drop silently. **[P] + [I]**

5. **The send path is the hard blocker, and `options=1` is not a reliable way
   to run the handler.** 0x6a8 is class **0x90** (WebProcessProxy), flags
   **0**, asynchronous. In WebKit-7616, `Encoder::isSyncMessage()` is
   **name-based** (`messageIsSync(messageName())`), not a header bit; 0x6a8 is
   not a sync message. The bit set by `options=1` is
   `MessageFlags::DispatchMessageWhenWaitingForSyncReply` (bit0), **not** a
   sync marker. On the WebContent sender,
   `Connection::m_onlySendMessagesAsDispatchWhenWaitingForSyncReplyWhenProcessingSuchAMessage`
   defaults to **false** (`Connection.h`), and `WebProcess::initializeConnection`
   never sets it; the setter is only called in the UIProcess's
   `WebProcessProxy::connectionWillOpen`. Therefore `conn+0x22 == 0`, and
   `0x70b292..0x70b2b7` takes the `al=1` branch → `0x710ee0(enc,1)` sets
   bit0. The UIProcess's `Connection::processIncomingMessage` sees bit0 on
   0x6a8, which is not `AllowedWhenWaitingForSyncReply`, and calls
   `dispatchDidReceiveInvalidMessage`; `WebProcessProxy::didReceiveInvalidMessage`
   **terminates the WebContent** before the normal dispatcher runs. Thus the
   `options=1 + wake` wedge is the invalid-message termination **before** any
   `frame->disconnect()`. In no case is the message sync-dispatched to
   `0x52f5c3` (that dispatcher handles only 0x9bd/0x9be/0x9bf and would return
   0 for 0x6a8 anyway). The deterministic way to reach `0x52d9a7` is
   `options=0`, with or without the bit32 force-wake. Hardware has not yet
   produced a clean async send (4/4 renderer deaths in the prior 0x6b2/0x6a3
   probes). **[P] for the flag default and normal-dispatcher routing; [P] for
   the hardware history; [I] for the exact hardware timing.**

6. **Verdict: DoS-only and operationally closed with the current send
   primitive; not a viable memory-safety/UAF lead.** Do not spend hardware on
   0x6a8. If a safe async send is ever found, 0x55a (`DidGetImageForFindMatch`)
   is the next lead; 0x59c, 0x6b8, 0x6b0 follow. See §8/§9.

---

## 1. Wire identity — `WebProcessProxy_DidDestroyFrame`, class 0x90, async

Wire-ID table base `0x325f5b0`, 16-byte records
(`+0 u64 name_ptr`, `+8 u16 receiver_class`, `+10 u8 flags`).
Record `0x6a8`: `0x325f5b0 + 0x6a8*16 = 0x3266030`, file `0x326a030`:

```
0000000003266030  00 00 00 00 00 00 00 00 90 00 00 00 00 00 00 00
```

- name relocation: slot `0x3266030` → `R_X86_64_RELATIVE` add `0x2f2c8b8`;
  string `0x2f2c8b8` = **`WebProcessProxy_DidDestroyFrame`**;
- receiver class **0x90** (WebProcessProxy, normal);
- flags **0** (not synchronous);
- no sync variant exists for 0x6a8. The sync WebProcessProxy records are
  0x9bd/0x9be/0x9bf (`WebProcessProxy_GetNetworkProcessConnection`,
  `WebProcessProxy_RenderTreeAsText`, `WebProcessProxy_ShouldTerminate`),
  class **0x190**, and they are the only IDs handled by the sync dispatcher
  (§7). **[P]**

The WebContent-side sender is at **0x86ec80** (`WebProcess::removeWebFrame`),
with `mov esi,0x6a8` at **0x86eed2**. This is the ground truth for the body:
it reserves three 8/8 fields and writes `r15`, `r14`, `rbx` at
`0x86eef2`/`0x86ef07`/`0x86ef1c`, then calls `0x70b210` with
`edx=0` (options=0) and `ecx=0` (flags=0) at `0x86ef2f`. **[P]**

---

## 2. Exact wire body and ABI

`WebKit-7616` source:

```cpp
// Source/WebKit/UIProcess/WebProcessProxy.messages.in
messages -> WebProcessProxy LegacyReceiver {
    ...
    DidDestroyFrame(WebCore::FrameIdentifier frameID, WebKit::WebPageProxyIdentifier pageID)
    ...
}
```

`WebCore::FrameIdentifier` is
`ProcessQualified<ObjectIdentifier<FrameIdentifierType>>`; `ProcessQualified`
encodes **`m_object` first, then `m_processIdentifier`**
(`Source/WebCore/platform/ProcessQualified.h`):

```cpp
template<typename Encoder> void encode(Encoder& encoder) const
{ encoder << m_object << m_processIdentifier; }
```

Therefore the wire body is:

| # | field | type | validation in the receiver |
|---|---|---|---|
| 1 | `frameID.object()` | u64 | reject `0`, `0xffffffffffffffff` |
| 2 | `frameID.processIdentifier()` | u64 | reject `0`, `0xffffffffffffffff` |
| 3 | `pageID` (`WebPageProxyIdentifier`) | u64 | reject `0`, `0xffffffffffffffff` |

There is no length prefix, no optional, no embedded IPC header, and no other
field. **Both halves of the frame identifier and the page ID are fully
attacker-chosen.** The `pageID` is a `WebPageProxyIdentifier`, not the
WebContent's `PageIdentifier` (`webPageID`): `WebFrame::invalidate()` sends
`m_page->webPageProxyIdentifier()` in the legitimate path
(`Source/WebKit/WebProcess/WebPage/WebFrame.cpp`). **[P]**

The generated sender at `0x86ec80` has the ABI
`removeWebFrame(WebProcess* this, FrameIdentifier frameID, optional<WebPageProxyIdentifier> pageID)`:
`rdi=WebProcess*`, `rsi=#1`, `rdx=#2`, `rcx=pageID value`, `r8b=has_value`.
At `0x86ec91` it loads the stack-canary global, then at `0x86ec98`–`0x86ec9e`
saves `rcx/rbx`, `rdx/r14`, `rsi/r15`; at `0x86eeb0` it tests
`[rdi+0x20]` (`parentProcessConnection`) and `r8b`; if both are non-null it
allocates the encoder (`0x325e70(0x240)`), writes `0x6a8` with destID 0
(`0x710dc0`), writes the three u64s, and calls `0x70b210(conn,&enc,0,0)`.
It does the `m_frameMap.remove(frameID)` at `[WebProcess+0xd0]` before this
regardless of whether the key exists, so calling the sender with a
non-resident cross-process frame ID still sends. **[P]**

---

## 3. Receiver decode at `0x52d9a7` — exact instructions

Normal WebProcessProxy dispatcher `0x52d4f0`; the message-name read and class
range check are at `0x52d542`:

```
52d542  0f b7 42 32        movzx eax, word [rdx+0x32]   ; message name
52d546  05 5b f9 ff ff     add   eax, 0xfffff95b       ; eax -= 0x6a5
52d54b  83 f8 13           cmp   eax, 0x13             ; 0x6a5..0x6b8
52d54e  0f 87 85 1d 00 00  ja    0x52f2d9
52d554  48 8d 0d 65 43 af 02 lea  rcx, [rip+0x2af4365]  ; table 0x30218c0
52d55b  48 63 04 81        movsxd rax, dword [rcx+rax*4]
52d55f  48 01 c8           add   rax, rcx
52d562  ff e0              jmp   rax
```

Index `0x6a8 - 0x6a5 = 3`; entry `0x30218cc` = `e7 c0 50 fd` (-0x2af3f19)
relative to `0x30218c0` → **`0x52d9a7`**. **[P]**

Decode/validation trace (file offsets in parentheses):

```
52d9a7  (5319a7)  48 8b 72 08        mov rsi,[rdx+8]      ; cursor
52d9ab            48 8b 7a 10        mov rdi,[rdx+0x10]   ; end
52d9af            48 8b 0a           mov rcx,[rdx]        ; start
...               align8/bounds-check 8
52d9f0            0f 84 f8 03 00 00  je 0x52ddee
52ddee  (531dee)  48 8b 36           mov rsi,[rsi]        ; #1 = object
52ddf1            41 b0 01           mov r8b,1
52ddf4            41 f6 c0 01        test r8b,1
52ddfe            4c 8d 46 ff        lea r8,[rsi-1]
52de02            49 83 f8 fd        cmp r8,-3
52de06            0f 87 e5 13 00 00  ja 0x52f1f1          ; reject 0 / -1
...               bounds-check next 8
52de43            0f 84 8a 04 00 00  je 0x52e2d3
52e2d3  (5322d3)  48 8b 00           mov rax,[rax]        ; #2 = processIdentifier
52e2eb            4c 8d 48 ff        lea r9,[rax-1]
52e2ef            49 83 f9 fd        cmp r9,-3
52e2f3            0f 87 f8 0e 00 00  ja 0x52f1f1          ; reject 0 / -1
...               bounds-check next 8
52e397  (532397)  49 8b 08           mov rcx,[r8]         ; #3 = pageID
52e3a7            48 8d 79 ff        lea rdi,[rcx-1]
52e3ab            48 83 ff fe        cmp rdi,-2
52e3af            0f 83 3c 0e 00 00  jae 0x52f1f1         ; reject 0 / -1
52e3fc  (5323fc)  4c 89 ff           mov rdi,r15           ; this = WebProcessProxy*
52e3ff            48 89 c2           mov rdx,rax           ; #2
52e402            e8 c9 e2 ed ff     call 0x40c6d0         ; m_pageMap[pageID]
```

Notes:

- The only validation is the `lea x-1; cmp -3/-2; ja/jae` idiom. `#1`/`#2`
  reject only `0` and `UINT64_MAX`; `#3` rejects only `0` and `UINT64_MAX`.
  There is **no** `MESSAGE_CHECK`, no `frameID.processIdentifier() ==
  senderProcess`, and no frame/page association check. **[P]**
- `rcx` (the pageID) is the map key; `rdx` is the frame's process identifier,
  passed through to the frame lookup. The object half `#1` is held in `r14`/
  `r15`/`rsi` and passed to `0x7c8340`/`0x77a8b0` as the first FrameIdentifier
  half. **[P]**
- Failure paths jump to `0x52f1f1`, which returns without side effects.
  Invalid/unknown keys drop silently; no crash. **[P]**

---

## 4. Handler semantics — `0x40c6d0` → `0x7c8340` → `0x77a8b0` → `0x7554c0`

### 4.1 `m_pageMap[pageID]`

`0x40c6d0` is a 5-byte thunk `jmp 0x7c8340`. `0x7c8340`:

```
7c834b  48 8b 87 50 01 00 00   mov rax,[rdi+0x150]     ; m_pageMap
7c835b  49 89 c8              mov r8,rcx              ; key = pageID
7c835e  8b 78 f8              mov edi,[rax-8]         ; mask
...      WTF IntHash of rcx
7c83bb  4e 8b 14 08           mov r10,[rax+r9]        ; key compare
7c83f6  4a 8b 7c 00 08        mov rdi,[rax+r8+8]      ; value (ref-counted handle)
7c8400  f0 ff 07              lock inc dword [rdi]
7c8403  4c 8b 77 08           mov r14,[rdi+8]
7c8437  48 8d 05 02 3e 9f 02  lea rax,[rip+0x29f3e02] ; 0x31bc240
7c843e  49 39 46 f0           cmp [r14-0x10],rax      ; WebPageProxy vtable
7c8442  0f 85 a6 00 00 00     jne 0x7c84ee (ud2)
7c8448  f0 41 ff 46 f8        lock inc [r14-8]
7c844d  49 8d 5e f0           lea rbx,[r14-0x10]      ; WebPageProxy*
7c846b  48 89 df              mov rdi,rbx
7c846e  e8 3d 24 fb ff        call 0x77a8b0           ; WebPageProxy::didDestroyFrame
```

`0x31bc240` is the `WebPageProxy` vtable (the same one used by
`processForIdentifier` / page map lookups). Unknown `pageID` returns null at
`0x7c847e`; no crash. The CFI/vtable checks make a corrupted map value `ud2`,
not a controlled call. **[P]**

### 4.2 `WebPageProxy::didDestroyFrame` (`0x77a8b0`)

```
77a8be  49 89 f7              mov r15,rsi              ; #1 (object)
77a8c1  48 89 f7              mov rdi,rsi
77a8c4  48 89 d6              mov rsi,rdx              ; #2 (process)
77a8c7  49 89 d6              mov r14,rdx
77a8ca  e8 51 8e fd ff        call 0x753720            ; WebFrameProxy::webFrame(frameID)
77a8cf  48 89 c3              mov rbx,rax              ; frame or null
77a8d2  48 8d 0d 67 19 a4 02  lea rcx,[rip+0x2a41967]  ; 0x31bc240
77a8d9  49 39 0c 24           cmp [r12],rcx            ; this page vtable
77a8df  49 8b bc 24 d0 00 00 00 mov rdi,[r12+0xd0]     ; page's WebProcessProxy
77a8e7  ...                    call 0x7ac660            ; processPool()
77a8f8  ...                    cmp [rax],0x31b...      ; pool vtable
77a904  48 8b b8 40 01 00 00  mov rdi,[rax+0x140]      ; automationSession()
77a90e  74 17                 je 0x77a927
77a910  ...                    cmp [rdi],0x31b...      ; automation session vtable
77a91c  4c 89 fe              mov rsi,r15
77a91f  4c 89 f2              mov rdx,r14
77a922  e8 29 6a 07 00        call 0x7f1350            ; automationSession->didDestroyFrame(frameID)
77a927  48 85 db              test rbx,rbx
77a92a  74 1c                 je 0x77a948
77a92c  48 8d 05 8d 3e a4 02  lea rax,[rip+0x2a43e8d] ; WebFrameProxy vtable
77a933  48 39 03              cmp [rbx],rax
77a936  75 21                 jne 0x77a959 (ud2)
77a938  48 89 df              mov rdi,rbx
77a943  e9 78 ab fd ff        jmp 0x7554c0            ; WebFrameProxy::disconnect()
```

Source (`Source/WebKit/UIProcess/WebPageProxy.cpp`):

```cpp
void WebPageProxy::didDestroyFrame(FrameIdentifier frameID)
{
    // ...
    ASSERT(WebFrameProxyMap::isValidKey(frameID));
    auto* frame = WebFrameProxy::webFrame(frameID);   // global allFrames()
#if ENABLE(WEB_AUTHN)
    if (auto* page = frame ? frame->page() : nullptr)
        page->websiteDataStore().authenticatorManager().cancelRequest(page->webPageID(), frameID);
#endif
    if (auto* automationSession = process().processPool().automationSession())
        automationSession->didDestroyFrame(frameID);
    if (frame)
        frame->disconnect();
}
```

Key facts:

- `0x753720` is `WebFrameProxy::webFrame(FrameIdentifier)`, which looks up the
  **global** `allFrames()` map at `[0x336df60]` (BSS; `LazyNeverDestroyed`
  control at `0x336df68`). It is not scoped to the selected page or process.
- The selected `pageID` only supplies `this` for
  `process().processPool().automationSession()`. The frame's own
  `frame->page()` (for the compiled auth path) and `frame->disconnect()` are
  independent of `pageID`.
- **No `frame->page() == this`, no `frame->processID() ==
  this->coreProcessIdentifier()`, no sender check.** This is the
  confused-deputy core. **[P]**

### 4.3 `WebFrameProxy::disconnect` (`0x7554c0`)

Source (`Source/WebKit/UIProcess/WebFrameProxy.cpp`):

```cpp
void WebFrameProxy::disconnect()
{
    if (m_parentFrame)
        m_parentFrame->m_childFrames.remove(*this);
}
```

Binary:

```
7554c0  55                       push rbp
7554ca  48 8b 8f 68 01 00 00     mov rcx,[rdi+0x168]      ; m_parentFrame WeakPtr impl
7554d1  48 85 c9                 test rcx,rcx
7554d4  0f 84 ba 01 00 00        je 0x755694             ; no parent -> return
7554da  48 8b 59 08              mov rbx,[rcx+8]          ; parent object
7554e7  ...                      check parent WebFrameProxy vtable
7554f7  f0 ff 47 08              lock inc dword [rdi+8]   ; temporary Ref to *this
7554fe  48 8b 93 50 01 00 00     mov rdx,[rbx+0x150]      ; parent->m_childFrames
...      ListHashSet remove by key = this
7555e5  4a c7 04 c2 ff ff ff ff  mov qword [rdx+r8*8],-1 ; tombstone
...
755688  4c 89 f0                 mov rax,r14              ; rax = this
75568b  48 8d 48 08              lea rcx,[rax+8]
75568f  f0 ff 09                 lock dec dword [rcx]     ; release temporary Ref
755692  74 0b                    je 0x75569f              ; last ref -> destructor path
755694  ... ret
```

The `lock inc [rdi+8]` at `0x7554f7` is crucial: `disconnect()` takes a
temporary strong reference to the frame before removing the parent's
`Ref<WebFrameProxy>` from the `ListHashSet`. Even if the parent's Ref is the
last other strong reference, the frame survives the unlink and is only
released at `0x75568f`, after the list node is unlinked. This removes the
obvious "destroyed while inside its own method" hazard. **[P]**

---

## 5. Lifetime / ownership audit — no UAF found

### 5.1 The ownership graph

From `Source/WebKit/UIProcess/WebFrameProxy.h` (7616):

```cpp
class WebFrameProxy : public API::ObjectImpl<...>, public CanMakeWeakPtr<...>, public CanMakeCheckedPtr {
    ...
    WeakPtr<WebPageProxy> m_page;
    Ref<WebProcessProxy> m_process;
    WebCore::PageIdentifier m_webPageID;
    ...
    WebCore::FrameIdentifier m_frameID;
    ListHashSet<Ref<WebFrameProxy>> m_childFrames;   // strong parent -> child
    WeakPtr<WebFrameProxy> m_parentFrame;            // weak child -> parent
    std::unique_ptr<ProvisionalFrameProxy> m_provisionalFrame;
    RefPtr<RemotePageProxy> m_remotePageProxy;
    ...
};
```

`allFrames()` is a **raw** map:

```cpp
static HashMap<FrameIdentifier, WebFrameProxy*>& allFrames()
{
    static NeverDestroyed<HashMap<FrameIdentifier, WebFrameProxy*>> map;
    return map.get();
}
WebFrameProxy* WebFrameProxy::webFrame(FrameIdentifier id) { ... return allFrames().get(id); }
WebFrameProxy::~WebFrameProxy()
{
    ...
    ASSERT(allFrames().get(m_frameID) == this);
    allFrames().remove(m_frameID);
}
```

The frame is kept alive by strong refs:

- parent's `m_childFrames` (`Ref<WebFrameProxy>`),
- `WebPageProxy::m_mainFrame` / `m_openerFrame` / `m_focusedFrame`
  (`RefPtr<WebFrameProxy>`, source lines 2909/2911/2913),
- `ProvisionalPageProxy::m_mainFrame` (`RefPtr`),
- `SuspendedPageProxy::m_mainFrame` (`Ref`),
- transient `RefPtr frame = WebFrameProxy::webFrame(frameID)` in most
  frame-scoped handlers,
- transient `Ref { *this }` captures in async callbacks.

`WebFrameProxy::m_page` is a `WeakPtr`; `m_parentFrame` is a `WeakPtr`;
`m_process` is a strong `Ref<WebProcessProxy>` (so the process outlives the
frame proxy). There is **no persistent raw `WebFrameProxy*` member** in the
audited page/provisional/suspended classes. **[P]**

### 5.2 What `disconnect()` does and does not do

It does **not**:

- remove the frame from `allFrames()`;
- clear `m_frameID`, `m_page`, `m_process`, or `m_parentFrame`;
- destroy the frame's children (they remain in the detached frame's
  `m_childFrames`, which keeps them alive);
- send any IPC to the WebContent;
- notify the WebContent that the frame is gone.

It does:

- remove the strong `Ref` from the parent's `m_childFrames`;
- if that was the last strong ref, the frame is destroyed at the end of
  `disconnect()` (temporary Ref release at `0x75568f`), and its destructor
  removes the `allFrames()` entry and recursively releases its own
  `m_childFrames` (destroying descendants, whose destructors remove their
  `allFrames()` entries);
- if another strong ref exists (`m_focusedFrame`, a pending `RefPtr` handler,
  `m_mainFrame`/suspended/provisional), the frame stays alive but is no longer
  in the parent's child set.

Both outcomes leave `allFrames()` consistent: either the frame is alive and
still in the map (but detached from its parent), or it is destroyed and its
destructor removed the map entry. There is no "map entry points at freed
memory" outcome from this path. **[P]**

### 5.3 Direct handler safety

`WebPageProxy::didDestroyFrame` holds only a raw `frame` from `allFrames()`.
It uses `frame` for:

1. `frame->page()` (auth path, if compiled) — before disconnect;
2. `frame->disconnect()` — the call itself.

After `disconnect()` returns, it does not touch `frame` again. If the frame
was destroyed inside `disconnect()`, the raw pointer is stale but unused. This
is not a UAF in the executed path. **[P]**

The automation callback `0x7f1350` (`WebAutomationSession::didDestroyFrame`)
takes only the `FrameIdentifier` and does:

```cpp
void WebAutomationSession::didDestroyFrame(FrameIdentifier frameID)
{
    auto handle = m_webFrameHandleMap.take(frameID);
    if (!handle.isEmpty())
        m_handleWebFrameMap.remove(handle);
}
```

It does not dereference a `WebFrameProxy*`. **[P]**

### 5.4 Later operations that can touch the detached frame

The WebContent does **not** learn that the UIProcess dropped its frame proxy.
The following later paths were audited:

| later operation | what it does with the detached frame | outcome |
|---|---|---|
| `WebFrame::invalidate()` (frame destruction/page close) | sends `DidDestroyFrame(frameID, webPageProxyIdentifier)` | `webFrame(frameID)` returns null (proxy destroyed) or the live detached frame; `disconnect()` second time is a `ListHashSet::remove` no-op; automation map `take` no-op. No double free. |
| `DidCreateSubframe(parent, newFrameID)` with the detached frame as parent | `webFrame(parentID)` → null if destroyed → `MESSAGE_CHECK` (connection termination); if alive → `parent->didCreateSubframe` creates a child under the detached parent. | DoS / detached-subtree logic, no memory error. |
| `FocusedFrameChanged(frameID)` | `webFrame(*frameID)` → null → `MESSAGE_CHECK(m_process, frame)` | DoS (connection termination), no UAF. |
| `UpdateRemoteFrameSize(frameID, size)` | `webFrame(frameID)` → null → `ASSERT_NOT_REACHED(); return` | release no-op; no UAF. |
| `requestGeolocationPermissionForFrame` / other `MESSAGE_CHECK(m_process, frame)` handlers | null → `MESSAGE_CHECK` | DoS. |
| `requestStorageAccessConfirm(..., frameID, ...)` | passes `WebFrameProxy::webFrame(frameID)` (possibly null) to `m_uiClient` | app/UI-client null deref possible; outside WebKit, not a reliable UAF. |
| `WebPageProxy::close()` → `disconnectFramesFromPage()` | walks `m_mainFrame` and its `m_childFrames`, not the detached frame | detached frame is skipped; if still alive via `m_focusedFrame`/pending `RefPtr`, its `m_page` weak pointer becomes null; destructor later removes `allFrames`; no dangling map entry. |
| process swap / suspended page / provisional page | main-frame handles are `RefPtr`/`Ref`; main frames have no parent so `disconnect()` is a no-op; subframe detach only removes it from the parent's child set, which is what `frameTreeCreationParameters()` iterates. | detached subframe is omitted from the UI tree; WebContent still has it; DoS/logic. |
| `WebAutomationSession::loadTimerFired` / navigation callbacks | `findPageForFrameID` does `if (auto* frame = webFrame(frameID)) return frame->page(); return nullptr;` | null-safe. |
| `WebPageProxy::frameTreeCreationParameters()` / `getAllFrames` | iterates `m_childFrames` | detached frame absent; no UAF. |

No audited later path dereferences a **freed** `WebFrameProxy*`. The worst
observed outcomes are:

- a null `WebFrameProxy*` passed to a path that lacks a null check
  (`requestStorageAccessConfirm` → UI client), or
- a `MESSAGE_CHECK` failure that terminates the page/connection, or
- a frame-tree/UI inconsistency (detached subframe still alive in the
  WebContent, missing in the UIProcess).

All are **DoS/logic**, not memory corruption. **[P] + [I]**

### 5.5 Why the obvious UAF interleaving is closed

A classic UAF would require a UIProcess handler to hold a raw
`WebFrameProxy*` across a nested run loop, then have the attacker's 0x6a8
destroy the frame, then resume and deref. Two reasons this is not reachable
with 0x6a8:

1. **The page/frame holders are RefPtr/WeakPtr**, as above; a handler that
   resolves the frame into a `RefPtr` keeps it alive. The raw-`auto*` cases
   (`updateRemoteFrameSize`, `focusedFrameChanged`,
   `requestGeolocationPermissionForFrame`) use the pointer immediately, with a
   null check or `MESSAGE_CHECK`.
2. **0x6a8 is an async message.** During a UIProcess sync wait,
   `Connection::waitForSyncReply` dispatches only messages diverted by
   `SyncMessageState` (sync messages marked `ShouldDispatchWhenWaitingForSyncReply`).
   Ordinary async messages stay in `m_incomingMessages` until the main run
   loop returns. 0x6a8 is not declared `AllowedWhenWaitingForSyncReply`; if it
   were force-marked dispatch-while-waiting, `processIncomingMessage` would
   call `dispatchDidReceiveInvalidMessage` and kill the connection. So the
   attacker cannot inject 0x6a8 *inside* an unrelated UI handler's sync wait.
   **[P] for the dispatch rule; [I] for the absence of a nested-loop caller in
   the audited subset.**

Residual risk [I]: some unaudited UI-client callback could spin a nested run
loop while holding a raw frame pointer. We did not find one in the WebKit
frame-holder graph; this is a "not proven" rather than "proven impossible"
statement.

---

## 6. Can a WebContent choose a valid FrameIdentifier for another page/process?

### 6.1 Frame IDs are per-process, monotonic, and shared

`FrameIdentifier` is `ProcessQualified<ObjectIdentifier<FrameIdentifierType>>`.
`ObjectIdentifierMainThreadAccessTraits::generateIdentifierInternal()`
(`Source/WTF/wtf/ObjectIdentifier.cpp`) is:

```cpp
uint64_t ObjectIdentifierMainThreadAccessTraits::generateIdentifierInternal()
{
    ASSERT(isMainThread());
    static uint64_t current = 0;
    return ++current;
}
```

This is a **single process-global counter** (the function is not a template),
shared by every main-thread `ObjectIdentifier` type in that WebContent process.
Frame IDs are therefore small, sequential, and **not per-page**. A frame ID
is `(processIdentifier, objectIdentifier)`, where `processIdentifier` is the
WebContent process's `ProcessIdentifier` (the same value the UIProcess uses
for that process). **[P]**

### 6.2 Site isolation off means one process can host multiple pages

The WebProcess has a `m_pageMap` of all pages it hosts, and a
`m_frameMap` `[WebProcess+0xd0]` of **all frames in the process**, keyed by
`FrameIdentifier` (`Source/WebKit/WebProcess/WebProcess.cpp`):

```cpp
WebFrame* WebProcess::webFrame(FrameIdentifier frameID) const
{ return m_frameMap.get(frameID).get(); }
void WebProcess::addWebFrame(FrameIdentifier frameID, WebFrame* frame)
{ m_frameMap.set(frameID, frame); }
```

With site isolation off **[I]**, one WebContent process hosts all frames of
all its pages (multiple tabs/pages), so a frame in page B is in the same
`m_frameMap` as a frame in page A. A WebContent ROP payload can read/enumerate
this map, or simply scan the small counter range. **[P] + [I]**

### 6.3 The pageID need not match the frame

The handler's `m_pageMap[pageID]` is the **sender's** `WebProcessProxy` page
map. The attacker can use its **own** `WebPageProxyIdentifier` (stored in its
`WebPage`, and passed by `WebFrame::invalidate()` in the legitimate path).
The selected page only supplies `process().processPool().automationSession()`;
the frame is resolved globally. So the attacker does not need the victim
page's `WebPageProxyIdentifier` or its process's page proxy. **[P]**

### 6.4 Same-process cross-page target: reachable in practice

Choose:

- `#1/#2` = a subframe of a victim page in the **same** WebContent process
  (known/enumerable from `m_frameMap`, or guessed as a small counter value);
- `#3` = the attacker's own `WebPageProxyIdentifier`.

The handler finds the victim's `WebFrameProxy` in `allFrames()` and calls
`disconnect()`. The victim frame is a subframe (if it were a main frame,
`m_parentFrame` would be null and disconnect would be a no-op). **[P] + [I]**

### 6.5 Cross-process target: reachable by brute force

For a frame in **another** WebContent process, `#2` must be that process's
`ProcessIdentifier`. This value is not exposed to WebContent JS, and the
attacker's `m_frameMap` only has its own process's frames. However:

- ProcessIdentifiers are small UIProcess-assigned integers.
- The handler validates only `!= 0 / != UINT64_MAX`; an invalid
  `(object, process)` pair simply misses `allFrames()` and is dropped
  silently (`0x753720` returns null; `0x77a8b0` skips disconnect).
- The attacker can brute force the cross product of small process IDs and
  small frame-object IDs with its own pageID `#3`, producing cross-process
  subframe detaches. There is no crash oracle, but the attempt is safe for
  invalid keys.

This is [I] because it depends on the number of live processes and the
attacker's ability to issue enough sends (which the send path currently
blocks). Same-process cross-page is the stronger, [P]-supported case. **[P] +
[I]**

### 6.6 What cannot be targeted

- **Main frames**: `m_parentFrame` is null; `disconnect()` is a no-op.
- **Frames with an invalid `m_parentFrame`**: `WeakPtr` is null; no-op.
- **Frames in a different `allFrames()` key**: no match; no-op.
- **A page with no subframes**: nothing to detach.

So the primitive is a **subframe detach**, not an arbitrary frame destroy.
**[P]**

---

## 7. Send path — what `options=1` really does, and why it is not a reliable way to run the handler

### 7.1 `isSyncMessage()` is name-based; the header bit is not a sync marker

`Source/WebKit/Platform/IPC/Encoder.h`:

```cpp
bool isSyncMessage() const { return messageIsSync(messageName()); }
```

`Source/WebKit/Platform/IPC/MessageFlags.h`:

```cpp
enum class MessageFlags : uint8_t {
    DispatchMessageWhenWaitingForSyncReply = 1 << 0,
    DispatchMessageWhenWaitingForUnboundedSyncReply = 1 << 1,
    UseFullySynchronousModeForTesting = 1 << 2,
    MaintainOrderingWithAsyncMessages = 1 << 3,
};
```

0x6a8's wire record has flags **0**, so `messageIsSync(0x6a8)` is **false**.
The message is asynchronous regardless of any header bit. The header bit set
by `options=1` is `DispatchMessageWhenWaitingForSyncReply` (bit0), **not** a
sync marker. The prior audits' "sync marker" label is a misnomer for this
branch. **[P]**

### 7.2 What `0x70b210` does with `options=1`

```
70b292  41 f6 c4 01        test r12b,1              ; options bit0
70b296  74 10              je   0x70b2a8
70b298  41 80 7e 22 01     cmp  byte [r14+0x22],1   ; conn+0x22
70b29d  b0 01              mov  al,1
70b29f  75 0f              jne  0x70b2b0
70b2a1  41 83 7e 58 00     cmp  dword [r14+0x58],0  ; conn+0x58
70b2a6  75 08              jne  0x70b2b0
70b2a8  b0 02              mov  al,2
70b2aa  41 f6 c4 02        test r12b,2              ; options bit1
70b2ae  74 0c              je   0x70b2bc            ; no flag at all
70b2b0  49 8b 7d 00        mov  rdi,[r13]
70b2b4  0f b6 f0           movzx esi,al
70b2b7  e8 24 5c 00 00     call 0x710ee0
```

`0x710ee0` is a flag setter, not a sync selector:

```
710ee0  83 fe 02        cmp  esi,2
710ee3  74 2a           je   0x710f0f
710ee5  83 fe 01        cmp  esi,1
710ee8  74 10           je   0x710efa
710eea  85 f6           test esi,esi
710eec  75 35           jne  0x710f23
710eee  ...             and  byte [rax],0xfe        ; clear bit0
710efa  ...             or   byte [rax],1           ; set bit0
710f04  ...             and  byte [rax],0xfd        ; clear bit1
710f0f  ...             and  byte [rax],0xfe        ; clear bit0
710f19  ...             or   byte [rax],2           ; set bit1
```

So the exact conditions are:

- `options` bit0 set **and** (`conn+0x22 != 1` **or** `conn+0x58 != 0`) →
  `0x710ee0(enc,1)` sets **MessageFlags bit0**
  (`DispatchMessageWhenWaitingForSyncReply`);
- `options` bit0 set **and** `conn+0x22==1` **and** `conn+0x58==0` → no bit0;
  if `options` bit1 is set, `0x710ee0(enc,2)` sets bit1
  (`DispatchMessageWhenWaitingForUnboundedSyncReply`), otherwise no flag;
- `options` bit0 clear → if `options` bit1 is set, set bit1; otherwise no
  flag (plain async).

On the WebContent sender side, `conn+0x22` is the
`m_onlySendMessagesAsDispatchWhenWaitingForSyncReplyWhenProcessingSuchAMessage`
member. It defaults to **false** (`Connection.h`), and
`WebProcess::initializeConnection` never sets it; the setter is called only
in the UIProcess's `WebProcessProxy::connectionWillOpen`. Therefore, for a
normal WebContent connection, `conn+0x22 == 0`, so `options=1` takes the
`al=1` branch and **sets bit0**. This is the key correction: `options=1` is
not a "sync path"; it sets the dispatch-while-waiting flag, and on 0x6a8 that
is an invalid flag. **[P]**

(The theoretical `conn+0x22==1 && conn+0x58==0` branch would set no bit0; if
the hardware ever ran with that state, `options=1` would degenerate to a plain
async send. The prior probe did not dump `conn+0x22`, so the observed wedge is
most consistent with the default false value above.) **[P] + [I]**

### 7.3 If bit0 is set, the message is rejected before the handler

`Source/WebKit/Platform/IPC/Connection.cpp`
(`processIncomingMessage`):

```cpp
if ((message->shouldDispatchMessageWhenWaitingForSyncReply() == YesDuringUnboundedIPC
        && !message->isAllowedWhenWaitingForUnboundedSyncReply())
    || (message->shouldDispatchMessageWhenWaitingForSyncReply() == Yes
        && !message->isAllowedWhenWaitingForSyncReply())) {
    dispatchDidReceiveInvalidMessage(message->messageName());
    return;
}
```

No receive queue is registered for the WebProcessProxy's own class 0x90 in
`WebProcessProxy`; its generated messages are handled by the
`didReceiveMessage` fallback, so `processIncomingMessage` reaches this
invalid-flag check. 0x6a8 is **not** declared
`AllowedWhenWaitingForSyncReply` in `WebProcessProxy.messages.in` (only the
sync messages and the explicit `AllowedWhenWaitingForSyncReply` messages
are). Therefore, when bit0 is set:

1. `dispatchDidReceiveInvalidMessage(0x6a8)` is called;
2. `WebProcessProxy::didReceiveInvalidMessage` logs it, calls `terminate()`
   on the **WebContent** process, and calls `didClose(connection)`;
3. the normal dispatcher `0x52d4f0` → `0x52d9a7` is **never called**, so
   `frame->disconnect()` never runs.

The prior hardware's "options=1 + wake returns and the UI wedges" is
consistent with this invalid-message termination: the sender renderer dies,
the page hangs/reloads, and no frame detach occurs. The wedge is **before** any
`frame->disconnect()`. **[P] for the source/binary path; [I] for the exact
hardware branch.**

Important caveat: if the sender's connection had `conn+0x22==1 &&
conn+0x58==0` and options bit1 is clear, `options=1` sets **no flag**, so it
is functionally identical to `options=0`; the handler can run. Thus
`options=1` is not *unconditionally* a "handler suppressed" shape, although
the WebContent default (`conn+0x22==0`) makes it one. The deterministic
shapes are:

- `options=0` (no bit0) → normal async → handler;
- bit0 set (via `options=1` in the normal connection state, or via
  `0x70b850`) → invalid-message termination → no handler.

The prior probe's "only returning shape" should be re-labelled from "sync
marker" to "invalid dispatch-while-waiting flag (or, if the flag was not set,
plain async)". If the encoder byte was actually dumped, that distinguishes
the two cases; the prior report did not resolve it. **[P] + [I]**

### 7.4 The sync dispatcher is a secondary cross-check

Even if one assumed the message were treated as sync, the
`WebProcessProxy::didReceiveSyncMessage` dispatcher `0x52f5c3` handles only
0x9bd/0x9be/0x9bf and returns **0** for 0x6a8 at `0x52f978`:

```
52f5c3  0f b7 42 32        movzx eax, word [rdx+0x32]
52f5c7  3d bd 09 00 00     cmp eax, 0x9bd
52f5d2  3d be 09 00 00     cmp eax, 0x9be
52f5dd  3d bf 09 00 00     cmp eax, 0x9bf
52f5e2  0f 85 90 03 00 00  jne 0x52f978
...
52f978  45 31 f6           xor r14d,r14d
52f9b6  44 89 f0           mov eax,r14d
52f9b9  ...                ret
```

But in 7616 this dispatcher is **not** reached for 0x6a8, because
`isSyncMessage()` is false. It is only a cross-check: there is no synchronous
handler for 0x6a8 on any path. **[P]**

### 7.5 Send-shape summary

| send shape | header flag | UIProcess path | 0x6a8 handler? |
|---|---|---|---|
| `0x70b210(conn,&enc,0,0)` | none | normal async → `didReceiveWebProcessProxyMessage` `0x52d4f0` → `0x52d9a7` | **yes** |
| `0x70b210(conn,&enc,0,0x100000002)` | none (bit32 is a send wake hint only) | same normal async path | **yes** |
| `0x70b210(conn,&enc,1,0x100000002)` and bit0 set | `DispatchMessageWhenWaitingForSyncReply` | invalid message → `didReceiveInvalidMessage` → `terminate()` | **no** (terminated before) |
| `0x70b210(conn,&enc,1,...)` and bit0 not set | none | same as `options=0` | **yes** |
| `0x70b850(...)` (sync send) | bit0/bit1 + sync ID | invalid/wait; no 0x6a8 sync handler | **no** |

The generated legitimate sender at `0x86ec80` itself uses
`options=0, flags=0` (`0x86ef2b xor edx,edx; 0x86ef2d xor ecx,ecx;
call 0x70b210`). This is the strongest proof that the correct shape is async
`options=0`. **[P]**

### 7.6 The async path is hardware-unproven

The prior probes established:

- `options=0` with flags `0` or `0x100000002` did not return (4/4 renderer
  deaths for 0x6b2/0x6a3; no `POC_RESULT round=...|tag=send`).
- `options=1 + 0x100000002` is the only returning shape, but it either sets
  the invalid bit0 (terminating the WebContent before the handler) or, if the
  connection state suppresses bit0, is just an async send; it cannot be
  relied on to reach 0x6a8's normal handler.
- `0x70b850` sets bit0/bit1 and appends a sync ID; 0x6a8 has no sync handler,
  so it would be rejected, block, or time out.
- Raw fd 3/6 writes desync the connection.

The prior sync audit found **no options=0-specific non-returning branch** in
`0x70b210`; the non-return is in the wake/lock/queue-state/thread context
(`0x70b673 -> 0x70b783` is a normal `xor r13d,r13d; ret`, and the only
non-return sites are lock/futex waits, the stack canary, and CFI `ud2`).
Therefore the `options=0` deaths are not a property of the message body; they
are an execution-context problem. But until an async send is demonstrated to
return, the lane is **operationally closed**. **[P] for the code paths; [I]
for the root cause of the deaths.**

Note the important nuance: in `0x70b210` the encoder is enqueued into the
outgoing ring **before** the wake path (`0x70b2c7..0x70b59c` enqueue,
`0x70b600` unlock, `0x70b673` wake decision). A fault in the wake path after
enqueue could leave the message queued or unsent; a renderer death at the
send call does not by itself prove the message was never delivered. But since
the only *returning* shape either terminates on the invalid flag or is
indistinguishable from `options=0`, a probe cannot rely on it. If a safe
async send is found, the handler executes on the UIProcess before any
downstream UI visibility effect; a frame detach would be observable on the
next UI-side frame-tree query. **[I]**

## 8. Verdict and (conditional) minimal probe

### 8.1 Verdict

- **Memory-safety/UAF: no.** The audited ownership graph is refcount-safe:
  parent → child is `Ref`, child → parent is `WeakPtr`, `disconnect()` takes a
  temporary `Ref`, the destructor removes the `allFrames()` entry, and the
  persistent page/suspended/provisional frame handles are `RefPtr`/`Ref`.
  No persistent raw `WebFrameProxy*` holder was found. Later frame-scoped
  messages either null-check, `MESSAGE_CHECK`, or no-op.
- **Impact if reachable: cross-page/cross-process subframe detach → frame-tree
  corruption, null-deref/`MESSAGE_CHECK` page-connection termination, UI
  inconsistency. DoS/logic only.**
- **Send path: closed.** `options=1 + wake` (the only returning shape) either
  sets the invalid `DispatchMessageWhenWaitingForSyncReply` bit and terminates
  the WebContent before the handler, or degenerates to a plain async send if
  the connection state suppresses the bit. It cannot be relied on to reach the
  handler. `options=0` is the only deterministic shape and has not yet
  returned on hardware.
- **Overall: DoS-only and operationally closed; not a viable memory-safety/UAF
  lead. Do not spend hardware on 0x6a8.**

### 8.2 If a safe async send is ever found — minimal probe

**Payload (manual encoder):**

```
enc = 0x325e70(0x240)
0x710dc0(enc, 0x6a8, 0)                  ; class 0x90, destID 0
p = 0x711420(enc, 8, 8); *(u64*)p = targetFrameObject   ; #1
p = 0x711420(enc, 8, 8); *(u64*)p = targetFrameProcess  ; #2
p = 0x711420(enc, 8, 8); *(u64*)p = ownPageID           ; #3
0x70b210(conn, &enc, 0, 0)               ; async, no sync marker
```

or, preferably, call the legitimate sender:

```
; rdi = WebProcess::singleton() (load [0x336e268])
; rsi = targetFrameObject, rdx = targetFrameProcess
; rcx = ownPageID, r8b = 1 (has_value)
call 0x86ec80
```

**Target choice:**

1. First: a disposable **subframe of the attacker's own page** (same
   process). This exercises the decode/map/disconnect path with no
   cross-page collateral. Do not target a main frame (no-op).
2. Then: a victim page's **subframe in the same WebContent process** (known
   from `m_frameMap` or small-ID scan) for the cross-page case.
3. Optional: a cross-process subframe by brute-forcing `(processID,
   objectID)` with the attacker's own pageID; invalid keys are dropped
   silently.

**Observable (non-destructive preferred):**

- UI-side frame-tree query before/after (inspector/automation
  `getAllFrames` / `GetFrameInfo`): the detached subframe is absent from the
  parent's `m_childFrames`.
- Or send a frame-scoped message for the detached frameID (e.g.
  `DidCommitLoadForFrame`) and observe the UIProcess `MESSAGE_CHECK`/page
  connection termination. This is a DoS oracle, not a memory-safety oracle.
- A negative control with an invalid frameID (`0xdead0001`,
  `0xdead0002`) and the attacker's own pageID should produce no detach and no
  crash; it only proves the decode/handler ran if the send returns.

**Safest send shape:** `options=0`, flags `0` (or `0x100000002` for a forced
wake); never `options=1`, never `0x70b850`, never a raw fd write. The
generated sender `0x86ec80` is the cleanest because it builds the exact
WebKit frame and uses `0x70b210(...,0,0)`.

**Do not run this on hardware with the current send primitive.** The only
returning shape either terminates on the invalid flag before the handler or
is indistinguishable from an async send; the deterministic async shape has
4/4 renderer deaths. The probe would either prove nothing (invalid/terminated
path) or kill the renderer without a controlled observation (async path).

---

## 9. If 0x6a8 is not worth hardware — next leads, ranked

The common gate is the **async send**, not the handler. Until an async
`options=0` send returns cleanly, every WebContent → UIProcess async handler is
equally blocked. With that caveat:

1. **0x55a `DidGetImageForFindMatch` — best memory-safety lead.**
   `ShareableBitmap::Handle` / `SharedMemory::Handle` decode, raw fd `close`,
   and the unresolved `width*height` vs `bytesPerRow*height` product check in
   `0x583830`/`0x717940`. Class 0x8a (WebPageProxy), async, destID = pageID.
   Same send blocker, but a real OOB/fd primitive if the send is solved.
2. **0x59c `SetCursor` — same bitmap/`WebCursor` path, simpler trigger.**
   `0x720a90`/`0x720c50`; no find/CSS prerequisite. Class 0x8a, async. The
   memory-safety question is the same as 0x55a; slightly lower because the
   cursor path may copy/validate differently.
3. **0x6b8 `UpdateBackForwardItem` — large decoder, un-audited.**
   `0x524140` decodes `BackForwardListItemState`; class 0x90, async, destID 0
   (same class as 0x6a8). Could contain nested vectors/strings with a
   length/ownership bug, but no fd/bitmap and no audit yet. Needs a decoder
   audit before it can outrank 0x59c.
4. **0x6b0 `GetNotifications` — URL/String decode + reply vector.**
   Class 0x90, async; the handler decodes a `URL` and `String` and produces a
   `Vector<NotificationData>` reply (0x8d0, class 0xa3). Lower memory-safety
   value; mostly deserializer robustness and reply-surface behavior.

0x6a8 is **not** in this list for hardware: its only reachable effect is a
subframe detach DoS, and the observed returning send shape terminates on the
invalid dispatch-while-waiting flag before it.

---

## 10. Appendix — key RVA / file-offset table

| item | RVA | file |
|---|---|---|
| wire table base | `0x325f5b0` | `0x32635b0` |
| 0x6a8 table slot | `0x3266030` | `0x326a030` |
| 0x6a8 name string | `0x2f2c8b8` | `0x2f308b8` |
| WebProcessProxy normal dispatcher | `0x52d4f0` | `0x5314f0` |
| normal dispatcher name/range | `0x52d542` | `0x531542` |
| normal table base | `0x30218c0` | `0x30258c0` |
| 0x6a8 table entry (idx 3) | `0x30218cc` | `0x30258cc` |
| 0x6a8 handler | `0x52d9a7` | `0x5319a7` |
| #1 object read | `0x52ddee` | `0x531dee` |
| #2 process read | `0x52e2d3` | `0x5322d3` |
| #3 pageID read | `0x52e397` | `0x532397` |
| final map call | `0x52e402` | `0x532402` |
| `m_pageMap` thunk | `0x40c6d0` | `0x4106d0` |
| `m_pageMap` body | `0x7c8340` | `0x7cc340` |
| `didDestroyFrame` | `0x77a8b0` | `0x77e8b0` |
| `WebFrameProxy::webFrame` | `0x753720` | `0x757720` |
| `WebFrameProxy::disconnect` | `0x7554c0` | `0x7594c0` |
| `allFrames()` map/init | `0x336df60` / `0x336df68` | `0x3371f60` / `0x3371f68` |
| WebProcessProxy sync dispatcher | `0x52f5c3` | `0x5335c3` |
| sync default (`return false`) | `0x52f978` | `0x533978` |
| WebContent sender (`removeWebFrame`) | `0x86ec80` | `0x872c80` |
| sender `mov esi,0x6a8` | `0x86eed2` | `0x872ed2` |
| sender `0x70b210` call | `0x86ef2f` | `0x872f2f` |
| `0x70b210` sendMessage | `0x70b210` | `0x70f210` |
| `0x70b850` sendSync | `0x70b850` | `0x70f850` |
| WebProcessProxy vtable | `0x31baf40` | `0x31bef40` |
| WebPageProxy vtable | `0x31bc240` | `0x31c0240` |

### 10.1 Selected raw bytes

0x6a8 wire record (`0x3266030`): `00..00 90 00 00 00 00..00`
(name pointer zero in file; relocation `0x3266030 -> 0x2f2c8b8`).

Handler entry (`0x52d9a7`):

```
52d9a7  48 8b 72 08   mov rsi,[rdx+8]
52d9ab  48 8b 7a 10   mov rdi,[rdx+0x10]
52d9af  48 8b 0a      mov rcx,[rdx]
...
52d9f0  0f 84 f8 03 00 00  je 0x52ddee
```

Object validation (`0x52ddee`):

```
52ddee  48 8b 36            mov rsi,[rsi]
52ddfe  4c 8d 46 ff         lea r8,[rsi-1]
52de02  49 83 f8 fd         cmp r8,-3
52de06  0f 87 e5 13 00 00   ja  0x52f1f1
```

Process validation (`0x52e2d3`):

```
52e2d3  48 8b 00            mov rax,[rax]
52e2eb  4c 8d 48 ff         lea r9,[rax-1]
52e2ef  49 83 f9 fd         cmp r9,-3
52e2f3  0f 87 f8 0e 00 00   ja  0x52f1f1
```

PageID validation (`0x52e397`):

```
52e397  49 8b 08            mov rcx,[r8]
52e3a7  48 8d 79 ff         lea rdi,[rcx-1]
52e3ab  48 83 ff fe         cmp rdi,-2
52e3af  0f 83 3c 0e 00 00   jae 0x52f1f1
```

Final call (`0x52e3fc`):

```
52e3fc  4c 89 ff            mov rdi,r15
52e3ff  48 89 c2            mov rdx,rax
52e402  e8 c9 e2 ed ff      call 0x40c6d0
```

Disconnect temp-Ref (`0x7554f7`):

```
7554f7  f0 ff 47 08         lock inc dword [rdi+8]
7554fe  48 8b 93 50 01 00 00 mov rdx,[rbx+0x150]
...
755688  4c 89 f0            mov rax,r14
75568b  48 8d 48 08         lea rcx,[rax+8]
75568f  f0 ff 09            lock dec dword [rcx]
```

Sender (`0x86ec80`):

```
86ec98  48 89 cb            mov rbx,rcx             ; pageID value
86ec9b  49 89 d6            mov r14,rdx             ; frame process
86ec9e  49 89 f7            mov r15,rsi             ; frame object
86eeb0  4c 8b 67 20         mov r12,[rdi+0x20]      ; parent connection
86eec5  bf 40 02 00 00      mov edi,0x240
86eeca  e8 a1 6f ab ff      call 0x325e70
86eed2  be a8 06 00 00      mov esi,0x6a8
86eed7  31 d2               xor edx,edx
86eedc  e8 df 1e ea ff      call 0x710dc0
86eef2  e8 29 25 ea ff      call 0x711420
86eef7  ...                 mov [rax],r15
86ef07  e8 14 25 ea ff      call 0x711420
86ef0c  ...                 mov [rax],r14
86ef1c  e8 ff 24 ea ff      call 0x711420
86ef21  48 8d 75 c8         lea rsi,[rbp-0x38]
86ef25  4c 89 e7            mov rdi,r12
86ef28  48 89 18            mov [rax],rbx
86ef2b  31 d2               xor edx,edx             ; options=0
86ef2d  31 c9               xor ecx,ecx             ; flags=0
86ef2f  e8 dc c2 e9 ff      call 0x70b210
```

Sync dispatcher (`0x52f5c3`):

```
52f5c3  0f b7 42 32         movzx eax,word [rdx+0x32]
52f5c7  3d bd 09 00 00      cmp eax,0x9bd
52f5d2  3d be 09 00 00      cmp eax,0x9be
52f5dd  3d bf 09 00 00      cmp eax,0x9bf
52f5e2  0f 85 90 03 00 00   jne 0x52f978
...
52f978  45 31 f6            xor r14d,r14d
...
52f9b6  44 89 f0            mov eax,r14d
52f9b9  ...                 ret
```

### 10.2 Source citations

- `Source/WebKit/UIProcess/WebProcessProxy.messages.in` (7616):
  `DidDestroyFrame(WebCore::FrameIdentifier frameID, WebKit::WebPageProxyIdentifier pageID)`.
- `Source/WebKit/UIProcess/WebPageProxy.cpp`: `didDestroyFrame` /
  `didCreateSubframe` / `focusedFrameChanged` / `close` /
  `disconnectFramesFromPage`.
- `Source/WebKit/UIProcess/WebFrameProxy.cpp`: `allFrames()`, `webFrame`,
  `disconnect`, `~WebFrameProxy`, `didCreateSubframe`,
  `frameTreeCreationParameters`.
- `Source/WebKit/UIProcess/WebFrameProxy.h`: `m_page` / `m_process` /
  `m_childFrames` / `m_parentFrame` / `m_frameID` types.
- `Source/WebKit/UIProcess/WebPageProxy.h`: `m_mainFrame`, `m_openerFrame`,
  `m_focusedFrame` are `RefPtr<WebFrameProxy>`.
- `Source/WebKit/UIProcess/ProvisionalPageProxy.h`:
  `RefPtr<WebFrameProxy> m_mainFrame`.
- `Source/WebKit/UIProcess/SuspendedPageProxy.h`:
  `Ref<WebFrameProxy> m_mainFrame`.
- `Source/WebKit/UIProcess/Automation/WebAutomationSession.cpp`:
  `didDestroyFrame` only `m_webFrameHandleMap.take(frameID)`.
- `Source/WebKit/WebProcess/WebProcess.cpp`: `removeWebFrame` sends
  `Messages::WebProcessProxy::DidDestroyFrame(frameID, *pageID)`.
- `Source/WebKit/WebProcess/WebPage/WebFrame.cpp`: `invalidate()` passes
  `m_page->webPageProxyIdentifier()`.
- `Source/WebCore/platform/ProcessQualified.h`: encode order
  `m_object` then `m_processIdentifier`.
- `Source/WTF/wtf/ObjectIdentifier.cpp`: process-global monotonic
  `static uint64_t current; return ++current;`.
- `Source/WebKit/Platform/IPC/Connection.cpp`: sync vs async dispatch and
  `dispatchMessageReceiverMessage`.

---

## 11. PROVEN vs INFERRED — summary and caveats

**Proven from bytes + matching source [P]:**

- 0x6a8 identity, class 0x90, async flags 0, exact three-u64 body and order.
- Only `0 != / != UINT64_MAX` validation; no page/sender/frame association
  check.
- `m_pageMap[pageID]` selects a `WebPageProxy`; `WebFrameProxy::webFrame`
  uses the global `allFrames()`; `frame->disconnect()` is reached.
- `disconnect()` only removes from the parent's `m_childFrames`; it takes a
  temporary `Ref`; the destructor removes `allFrames()`.
- Persistent page frame handles are `RefPtr`/`Ref`; parent link is `WeakPtr`.
- `options=1` sets `MessageFlags::DispatchMessageWhenWaitingForSyncReply`
  (bit0) when `conn+0x22 != 1` or `conn+0x58 != 0`, not a sync marker. On the
  WebContent sender `conn+0x22` is false by default, so bit0 is set; 0x6a8 is
  not `AllowedWhenWaitingForSyncReply`, so the message is rejected as invalid
  and terminates the WebContent before the normal dispatcher. Only the
  theoretical `conn+0x22==1 && conn+0x58==0` state would suppress bit0 and
  degenerate to `options=0`.
- The sync dispatcher `0x52f5c3` handles only 0x9bd/0x9be/0x9bf and would
  return false for 0x6a8, but it is not reached because `isSyncMessage()` is
  name-based and false for 0x6a8.
- The legitimate sender uses `options=0, flags=0`.

**Inferred [I]:**

- Site isolation is off on 14.00 (experimental, off-by-default in this era).
  If it were on, remote frames exist, but the same subframe-detach analysis
  applies; same-process cross-page is sufficient.
- Cross-process target reachability by brute-forcing small ProcessIdentifiers
  and object IDs; depends on the number of live processes and the send
  primitive.
- The root cause of the hardware `options=0` send deaths is wake/lock/queue/
  thread state, not the message body. The prior sync audit found no
  options=0-specific non-return branch; this report did not re-run hardware.
- No UAF in unaudited UI-client callback paths. We audited the WebKit frame
  holder graph and the frame-scoped handlers; a raw pointer held across a
  nested run loop in an out-of-scope client callback remains a theoretical
  residual risk, not a demonstrated primitive.

**Recommendation:** close 0x6a8 for the UIProcess memory-safety goal. It is a
DoS-only cross-page/cross-process subframe-detach confused deputy. The only
returning send shape observed on hardware sets the invalid dispatch-while-
waiting flag (terminating the WebContent before the handler); the only
deterministic handler shape is `options=0`, which has not returned on hardware.
Move the hardware budget to solving the async send gate, then to 0x55a
(bitmap/SharedMemory) as the next handler-level memory-safety lead.

*End of report.*
