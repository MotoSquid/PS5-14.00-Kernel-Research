# UIProcess-side IPC handlers in `libSceNKWebKit.sprx` (14.00)

Read-only static analysis of `dump/libSceNKWebKit.sprx` (plain ELF, base 0).
**File offset = VA + 0x4000** for every segment (verified against the program
headers; the prior "+0x4000 for text / +0x4000 for data" note is uniform).
Relocations are parsed from `.rela.dyn` (VA 0x3457080, 24-byte entries); the
loaded value of any table slot is `rel[slot_va]`.

## 0. TL;DR

1. The correct wire-ID table is still `0x325f5b0` (16-byte records). Record
   layout: `+0 u64 name_ptr`, `+8 u16 receiver_class`, `+9 u8 flags`
   (bit0 = synchronous message). `receiver_class` low byte is the class used
   by connection routing; e.g. WebPageProxy = **0x8a** (0x18a with sync bit).
2. There are **two** receivers registered under class 0x8a:
   - **`0x31bc240` = the real `WebPageProxy`**: slot +0x18 `didReceiveMessage`
     = **0x5087e0**, slot +0x20 `didReceiveSyncMessage` = **0x5187b0**.
     Confirmed by `WebProcessProxy::pageMap` lookup at 0x7c8340: it compares
     the found object's vtable against `lea rax,[rip+0x29f3e02]` →
     `0x31bc240` (0x7c8437..0x7c8442).
   - `0x31bc3e0` is a second 0x8a receiver (slot +0x10 = 0x743be0). It only
     implements inspector/progress/diagnostic messages; 120 of its 149 cases
     jump to a bare `ret` at 0x7454bb. It is **not** the page object for
     `destID=pageID` and must not be used to judge SetCursor etc.
3. **The old IDs are wrong.** `0xf8`, `0xb6`, `0x106`, `0x50b`, `0x50c` are
   not WebPageProxy messages. Correct IDs: SetCursor **0x59c**,
   DidGetImageForFindMatch **0x55a**, SetTextIndicator **0x5aa**,
   HandleMessage **0x577**, HandleSynchronousMessage **0x9a0**.
   `WrapCryptoKey`/`UnwrapCryptoKey` have **no entry at all** in the 14.00 wire
   table (strings exist at 0x2f4e6d0 / 0x2fb8d81 but no relocation references
   them); treat those surfaces as dead.
4. The real WebPageProxy dispatcher has a **full 149-case table**
   (0x3021398) and every message has a real handler, so SetCursor/find-match/
   text-indicator are live again — but through the corrected IDs.

## 1. Dispatch model and class enumeration

`IPC::Connection::dispatchMessage` selects a receiver by
`(receiver_class, destinationID)` and calls `[receiver_vtable+0x18]` (normal)
or `[receiver_vtable+0x20]` (sync). Both generated dispatchers read the wire
name at `decoder+0x32`, subtract the class's first ID, bounds-check, and jump
through a 4-byte relative table.

Key classes: 0x18 NetworkConnectionToWebProcess, 0x1b NetworkProcess,
0x1d NetworkProcessProxy, 0x77 WebAutomationSession, 0x85
WebInspectorUIProxy, 0x89 WebPage (WebContent side, 0x5bc–0x69e),
**0x8a WebPageProxy (0x527–0x5bb + sync 0x9a0–0x9a5)**, 0x8b
WebPasteboardProxy, 0x8e WebProcess, **0x8f WebProcessPool (0x6a3–0x6a4)**,
**0x90 WebProcessProxy (0x6a5–0x6b8)**, 0xa1
WebUserContentControllerProxy, 0xa3 merged process/reply table.

WebPageProxy normal dispatcher **0x5087e0**: `lea ecx,[rax-0x52a]`,
`cmp ecx,0x91`, table **0x3021398** for 0x52a–0x5bb, plus a second table
**0x30215e0** for 0x527–0x5b2 reached via `add eax,-0x527` at 0x508851.
Sync dispatcher **0x5187b0**: `add eax,-0x98f`, `cmp eax,0x21`, table
**0x3021810** for 0x98f–0x9b0.

WebProcessProxy dispatcher **0x52d540**: `add eax,-0x6a5`, `cmp eax,0x13`,
table **0x30218c0** (20 handlers). WebProcessPool dispatcher **0x52cb40**
handles only 0x6a3/0x6a4 by direct compare.

## 2. Verified handler addresses (selected)

| wire ID | name | case | handler |
|---|---|---|---|
| 0x55a | DidGetImageForFindMatch | 0x5088b9 | **0x514b90** |
| 0x59c | SetCursor | 0x5090b1 | **0x509eb0** |
| 0x5aa | SetTextIndicator | 0x508dd3 | **0x513d70** |
| 0x577 | HandleMessage | 0x508eb3 | **0x516e90** |
| 0x552 | DidFindStringMatches | 0x5088e9 | 0x514610 |
| 0x534 | DecidePolicyForNavigationActionAsync | 0x508ffe | large |
| 0x536 | DecidePolicyForResponse | 0x509091 | large |
| 0x9a0 | HandleSynchronousMessage | 0x519597 | — |
| 0x9a1 | LaunchOpenGLServerProcess | 0x519ada | — |
| 0x9a2 | LoadRecentSearches | 0x519e96 | — |
| 0x9a3 | LoadSynchronousURLSchemeTask | 0x51965f | — |
| 0x9a4 | PrintFrame | 0x5198b6 | — |
| 0x9a5 | ReachedApplicationCacheOriginQuota | 0x519e15 | — |
| 0x6a3 | WebProcessPool_HandleMessage | 0x52cb83 | native bridge |
| 0x6a4 | ReportWebContentCPUTime | 0x52cc14 | — |
| 0x6a5/6 | Create/DestroySpeechRecognitionServer | 0x52d564 / 0x52da25 | — |
| 0x6a8 | DidDestroyFrame | 0x52d9a7 | 0x7cc790 |
| 0x6a9 | DidDestroyUserGestureToken | 0x52d7c0 | 0x7cce70 |
| 0x6b0 | GetNotifications | 0x52d706 | — |
| 0x6b2 | PostMessageToRemote | 0x52dac7 | 0x7c8340 |
| 0x6b8 | UpdateBackForwardItem | 0x52db8c | 0x40c6c0 |

## 3. Candidates

### 3.1 ShareableBitmap::Handle decode (0x55a, 0x59c, 0x5aa) — memory safety
The handler for 0x55a (0x514b90) and the cursor handler 0x509eb0 both decode a
`ShareableBitmap`/`WebCursor` containing a `SharedMemory::Handle`.

- Encoder for the bitmap handle: **0x583730** (`ShareableBitmap::Handle`):
  `u32 width`, `u32 height`, format bytes, then `u32 size`, `u32 fd`
  (fields at source `+0,+4,+9,+8,+0xa,+0x10,+0x18`).
- Decoder: **0x583830**. Validates `width <= 0x7fffffff`, `height >= 0`
  (0x583913, 0x583920), then at 0x583ac5:
  `movsxd rcx,[rbp-0x64]; imul rax,rcx; shr rcx,0x20; jne fail;
   cmp [rbp-0x40],rax; jb fail` — this is a product check against the shared
  memory size.
- The same product check is duplicated in `SharedMemory` mapping at
  **0x717940**: 0x717987 `movsxd rcx,[r15+0x14]`, 0x71798b
  `mov eax,[r15+0x28]`, 0x71798f `imul rax,rcx`, 0x71799c
  `cmp [r14+8],rax`.
- **Uncertainty:** if `[..+0x14]` is `bytesPerRow` (as the 0x583ac5 field
  looks: it is the value returned by 0x717790, likely a stride), the check is
  correct. If it is `width` (pixels), the check is missing a `*4` and a
  bitmap with `size = width*height` but 4-byte pixels gives a 3× OOB read in
  UIProcess. This needs one dynamic confirmation; it is the strongest
  memory-safety lead found.
- 0x55a also **closes the decoded fd**: at 0x514c20 it reads the fd from the
  handle, and 0x514c40–0x514c51 loops `close(fd)` (PLT 0x2ad7950) ignoring
  only `EBADF`/`EINTR`. There is no visible check that the fd was actually
  transferred with `SCM_RIGHTS`, so a raw integer sent in the handle is
  interpreted as a UIProcess fd.

### 3.2 Attacker-chosen fd close (0x55a / 0x59c) — DoS / fd-reuse
Precondition: build a bitmap handle with `fd = N` (small UIProcess fd) and a
size that passes the product check. Expected: UIProcess `close(N)`. N=3/6
(the WebKit socketpair) or the connection's wake fd should kill the UIProcess
connection deterministically; closing `/dev/mp3` or a shared-memory fd can
leave a stale fd number that a later UIProcess `open()` reuses (fd-reuse →
type confusion). Confidence medium; depends on whether the fd decoder rejects
non-`SCM_RIGHTS` numbers (not visible in 0x583830/0x514b90).

### 3.3 `HandleMessage` 0x6a3 (WebProcessPool) — native bridge
Handler 0x52cb83 decodes a `String` (0x708410) then a `UserData` (0x71ad50)
and dispatches to the UI client. Sender is at 0x882a1c with **destination 0**
(`xor edx,edx`), payload built by 0x708330 (String) + 0x71ad10 (UserData).
This is the direct wire path behind `window.webkit.messageHandlers`; the JS
bridge was absent in probe445 but the UIProcess receiver may still be
registered. Highest reachability, no fd needed, attacker controls both the
message name and body.

### 3.4 `HandleSynchronousMessage` 0x9a0 — sync native bridge
Case 0x519597 decodes a `String` (0x708410) + `UserData` (0x71ad50) and sends
a reply through 0x40c880. Same native bridge but synchronous, so the UIProcess
client's return value comes back to us. Use the sync encoder path.

### 3.5 `PostMessageToRemote` 0x6b2 (WebProcessProxy) — confused deputy
Case 0x52dac7 reads a `u64 target` (validated `!=0`, `!=-1`), a second
`u64`, a variant byte, and a serialized body. It calls 0x40c6d0 →
**0x7c8340**, which hashes `target` into the map at `[WebProcessProxy+0x150]`,
finds an object, verifies vtable `0x31bc240`, and calls 0x77a8b0. If the map
is the page map, `target = pageID` re-dispatches an embedded message to
WebPageProxy with a caller-chosen destination/name, bypassing the outer class
byte; if it is a process map, it forwards to another WebProcess with
UIProcess authority. Either way this is a cross-receiver/cross-process
message-injection primitive. Confidence medium (map identity not fully
resolved).

### 3.6 WebProcessProxy destroy handlers 0x6a8/0x6a9
Both read an arbitrary `u64` ID (0x52d9a7 / 0x52da25), validate only
`!=0`/`!=-1`, and call 0x7cc790 / 0x7cce70, which hash-map-lookup and remove
the entry. Missing IDs return null safely, so duplicate destroy is unlikely to
double-free; type-confused IDs (frame vs gesture-token sharing a map) are the
only interesting case.

## 4. Ranking (WebContent → UIProcess, no extra primitives)

1. **0x6a3 HandleMessage** — easiest, no fd, native bridge.
2. **0x55a DidGetImageForFindMatch** — attacker-shaped bitmap handle + fd.
3. **0x59c SetCursor** — same bitmap path through `WebCursor` (0x720a90 /
   0x720c50); no CSS needed, the message can be sent directly.
4. **0x9a0 HandleSynchronousMessage** — sync native bridge, reply-readable.
5. **0x6b2 PostMessageToRemote** — confused deputy, strongest if the target
   map is the page map.
6. **0x6b8 UpdateBackForwardItem / 0x6b0 GetNotifications** — complex
   deserializers, not yet audited in depth.

## 5. Top 3 concrete probes

All probes use the proven builder:
`0x70b190(&S, conn, name, destID, &syncID)`; normal send
`0x70b210(conn,&S,0,0x100000002)`; sync `0x70b850(reply,conn,syncID,&S,0,+inf)`.
Append primitives: **0x711420(enc,size,align)** returns the write pointer;
**0x708330(enc, String\*)** appends a string; **0x71ad10(&UserData, enc)**
appends UserData; **0x583730(enc,&bitmapHandle)**, **0x5c8740(enc,&memHandle)**
and **0x5a53b0(enc,&imageData)** append the bitmap/image structures.

### Probe A — native bridge (0x6a3)
- name `0x6a3`, class 0x8f, **destID 0**, non-sync.
- payload: `0x708330(enc, &nameString)` then `0x71ad10(&bodyUserData, enc)`.
  Start with `name = "ping"`, body = a small `UserData`/serialized string.
- expected: UIProcess invokes the native script-message handler. Observable:
  host.log marker / app behaviour; a UIProcess crash means the handler
  misparsed the body. No reply for the normal variant.

### Probe B — bitmap handle / fd (0x55a)
- name `0x55a`, class 0x8a, destID = pageID, non-sync.
- payload: `0x5a53b0(enc,&imageData)` (three floats + bytes), then
  `0x5c8740(enc,&memHandle)`, then `0x583730(enc,&bitmapHandle)` with
  `{u32 width=1, u32 height=1, u32 size=4, u32 fd=N}`, then
  `0x711420(enc,4,4)` and write `u32 matchIndex=0`.
- try `N = 3, 4, 5, 6` (raw integer, no SCM_RIGHTS) and separately a real
  memfd of 4 bytes. Expected: UIProcess `close(N)` (connection death/restart)
  or a SIGBUS/SIGSEGV in the bitmap mapping. A UIProcess restart is success.
- repeat with `width=height=0x8000` and `size=width*height` to test the
  missing-stride hypothesis (expect SIGBUS if the ×4 is really missing).

### Probe C — synchronous native bridge (0x9a0)
- name `0x9a0`, class 0x8a + sync bit, destID = pageID.
- payload: `0x708330(enc,&nameString)` + `0x71ad10(&bodyUserData, enc)`, then
  `0x70b850` with `+inf` timeout.
- expected: UIProcess calls the app's synchronous message handler and returns
  a reply (or crashes). A reply frame echoing our syncID proves the native
  handler is reachable synchronously; a UIProcess restart is the fallback
  signal.

## 6. Uncertainty / caveats

- The 0x5087e0 vs 0x743be0 split is the main correction. 0x743be0's table was
  probably what the earlier audit sampled; it makes most messages look dead.
  The page object for `destID=pageID` is 0x31bc240 → 0x5087e0.
- The `width*height` vs `bytesPerRow*height` question in 0x583830/0x717940 is
  not resolved statically; one crash/no-crash probe decides it.
- Whether a raw integer fd is accepted without `SCM_RIGHTS` is not visible in
  the decode path; the fd-close primitive is conditional on that.
- `PostMessageToRemote`'s map at `[WebProcessProxy+0x150]` is either the page
  map or the process map; 0x7c8340's vtable check (0x31bc240) favours the page
  map, but the 0x77a8b0 tail call was not fully reversed.
- The 0x6a3/0x9a0 handlers hand attacker strings/UserData to UI-side client
  code that is not in this module; a memory bug there would be in the app, not
  in `libSceNKWebKit`, and is out of static scope here.
