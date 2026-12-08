# libSceNKWebKit.sprx — WebPage object & the real LaunchOpenGLServerProcess sender

Module `dump/libSceNKWebKit.sprx`, plain ELF base 0; runtime = load_base + VA.
Text file offset = VA + 0x4000. .data.rel.ro VA 0x3134000+, .bss VA 0x3358000+.

## 0. TL;DR — the prior audit's message IDs are wrong
`0x37348d8` (24-byte records) is a **name-sorted** descriptor array, not id→name.
The real wire-ID→name table is the 16-byte array **`0x325f5b0`**, indexed by the
u16 header by both the encoder (lea 0x70b272) and the receivers (lea 0x90f312).

| id | record | name |
|----|--------|------|
| 0x4a1 | 0x3263fc0 | WebAutomationSession_DidEvaluateJavaScriptFunction |
| 0x4fc | 0x3264570 | WebInspectorUIProxy_ShowCertificate |
| 0x4fd | 0x3264580 | **WebInspectorUIProxy_StartWindowDrag** ← 0x898880 |
| 0x9a0 | 0x3268fb0 | WebPageProxy_HandleSynchronousMessage |
| 0x9a1 | 0x3268fc0 | **WebPageProxy_LaunchOpenGLServerProcess** |
| 0x9a2 | 0x3268fd0 | WebPageProxy_LoadRecentSearches |
| 0xd3  | 0x32602e0 | NetworkProcessConnection_DidFinishPreconnection |
| 0xf8  | 0x3260530 | NetworkProcessProxy_ResourceLoadDidSendRequest |

Proof: receiver `0x5508f0` handles 0x4ff→setDockSide("bottom"), 0x500→"left",
0x501→"right" = WebInspectorUI_AttachedBottom/Left/Right. Definitive.
**0x898880 is `WebInspectorUI::startWindowDrag()` (0x4fd), not LaunchOpenGL.**
The real LaunchOpenGL id is **0x9a1** and it is synchronous.

## 1. WebPage class (WebProcess side; no RTTI, inferred from map/dispatch)
- vtable **0x31bc320**, secondaries `0x31bc368` (+0x10), `0x31bc398` (+0x20);
  refcount at **+0x8**. Dtor `0x8fd6f0`; didReceiveMessage `0x90f2e0` (slot 3).
- Size ≥0x480. Fields: +0x168/+0x170/+0x178 lazily-built interface stubs.
- `p+0x170` = WebInspectorUI helper (vt **0x31bb5e0**, ctor `0x897b80`, 0x98 B);
  its +0x50 is the inspector destID. NULL until an inspector msg arrives.

## 2. Live-object chain
WebProcess singleton: pointer **`0x336e268`** (guard `0x336e270`), getter
`0x86b2c0`, ctor `0x86b320` (0x250 B), vt 0x31bac60.
```
WP   = *(u64*)(base + 0x336e268)   ; WebProcess*
conn = *(u64*)(WP + 0x20)          ; IPC::Connection*
map  = *(u64*)(WP + 0x78)          ; m_pageMap; mask = *(u32*)(map-8)
entry i: key=*(u64*)(map+i*16) pageID, val=*(u64*)(map+i*16+8) WebPage*
valid: key!=0 && key!=-1 && val && *(u64*)val==base+0x31bc320
```
Lookup `0x86dba0`; insert/type-check `0x86dc50` (0x31bc320 at 0x86dd81).

## 3. 0x898880 (inspector, not LaunchOpenGL)
rdi = inspector helper (WebPage+0x170), not WebPage*. Calls 0x86b2c0, checks
WebProcess vt 0x31bac60, `conn=[WP+0x20]`, `destID=[rdi+0x50]`,
`0x710dc0(enc,0x4fd,destID)`, `0x70b210(conn,&enc,0,0)`. With a real WebPage*
it reads `[WebPage+0x50]` (not a destID) and sends StartWindowDrag elsewhere.

## 4. True LaunchOpenGL path (name **0x9a1**, SYNC)
Sent in the 0x198-B graphics-context client ctor `0x469020` (caller 0x458031):
`0x46932d` destID = messageSenderDestinationID() = pageID; `0x46936c`
`rsi=conn, edx=0x9a1, rcx=destID, r8=&syncID, call 0x70b190`; then `0x46938a`
`rdi=&reply, rdx=syncID, rcx=&enc, r8=0, xmm0=+inf, call 0x70b850`.
Payload is only the 8-byte sync ID (effectively no-arg).

## 5. probe464 result — what happened, what to do

Probe: base `0x83e44c000`, conn `0x1000188000`, pageID `0x26`, chain ok.
`0x70b190` returned `0x81a9ed258`; `0x70b210(conn,S,1,0x100000002)` never
returned (`send=-2`); no crash, no visible new process.

### 5.1 Function semantics
- **0x70b190** = `createSyncMessageEncoder(outEnc**, conn, name, destID,
  outSyncID*)`. `malloc(0x240)`; `0x710dc0(enc,name,destID)` (enc+0=u16 name,
  enc+8=u64 destID, enc+0x12=name, enc+0x18=destID); `*outEnc=enc`; bumps the
  global sync counter; `*outSyncID=counter`; appends the 8-byte sync ID to the
  payload (`0x711420(enc,8,8)`). **Returns outEnc (rdi), not the encoder.**
- **0x70b210** = `sendMessage(conn, &encoder, options, flags)`. rdi=conn,
  rsi=**pointer to the encoder pointer**, edx=options (bit0 = sync path; 1),
  rcx=flags (`0x100000002` sets bit 32 → wake; 0 skips wake). Optionally marks
  sync (`0x710ee0`), locks `conn+0xb0`, appends the encoder to the queue
  `conn+0xb8..0xd0`, unlocks, and if the queue was empty calls
  `[conn+0x30]->vtable[0x10]` to wake the IPC thread. **Returns bool; it does
  NOT wait.** It can block on the `conn+0xb0` lock (slow path `0x1004f90`) and
  on the `[conn]` refcount lock at 0x70b683.
- **0x70b850** = `sendSync(replyOut, conn, syncID, &encoder, options, timeout)`.
  Registers a waiter keyed by syncID in the `conn+0xf0` table (guarded by
  `conn+0xe8`), calls 0x70b210(option 1), then **blocks** via `[conn+0x10]` /
  `0x7090a0` until the reply or timeout (+inf). Decodes reply, frees encoder.

### 5.2 Correct send shape for 0x9a1
Sync message: payload = 8-byte sync ID at `S+8`; the reply must echo it.
- Blocking: `0x70b850(rdi=replyBuf, rsi=conn, rdx=R64(S+8), rcx=S, r8=0,
  xmm0=+inf)`. Needs the IPC thread to receive the reply and wake the waiter;
  a single-threaded ROP cannot service it.
- Non-blocking: `0x70b210(conn,S,1,0x100000002)` sends without a waiter; the
  launch should still happen, but the reply is unmatched (may drop/assert).
- If the ROP runs on the IPC thread (likely for an IPC-handler bug), **any**
  send self-deadlocks: 0x70b210 takes `conn+0xb0` already held by that thread,
  and 0x70b850 waits for that same thread. A helper thread / WorkQueue task is
  required. Probe464's non-return fits this (or a fault in `[conn+0x30]`).
  Check `R8(conn+0xb0)`: nonzero before the call = lock held.

### 5.3 Did `enc=0x81a9ed258` mean success?
No. 0x70b190 returns its out-pointer; if rax was captured, `0x81a9ed258` is
**S**, not the encoder. The encoder is `R64(S)`. Validate: `R16(enc)==0x9a1`,
`R64(enc+8)==0x26`, `R64(S+8)` set, and the payload holds that 8-byte ID.
Nonzero heap there proves the encoder was built, **not** sent. There is no
bool/ID return.

### 5.4 Observability of the UIProcess launch
- No log/string for 0x9a1 in this module; the send writes nothing to console.
  Only related name: dependency `libSceGLSlimVSH.prx` (string VA `0x33ded27`).
- The GL server is UIProcess-side: **no new fd in WebContent**, no device fd to
  probe. Do not look for one.
- Host-side: watch for a new pid. The server name is not in this module and on
  PS5 the GL/VSH server may be pre-existing, so "new process" may not appear.
- Best in-guest signal: after the send, create a WebGL context
  (`canvas.getContext('webgl')`) / do a trivial GL call; success or a changed
  error means the server is up. Otherwise there is **no reliable WebContent
  observable**; use a host process monitor and treat a UIProcess crash/restart
  as the fallback signal.

### 5.5 Recommended next probe
1. ARW-read `R8(conn+0xb0)`, `R8(conn+0x22)`, `R32(conn+0x58)`, `R64(conn)` ,
   `R64(conn+0x30)`, `R64(conn+0x40)`, `R64(S)` before calling anything.
2. If `conn+0xb0 != 0`, the send lock is held: do not call 0x70b210 on the
   hijacked thread. Post a task or spawn a helper thread; run steps 3-4 there.
3. Helper body: `0x70b190(S,conn,0x9a1,pageID,S+8)`, then
   `0x70b210(conn,S,1,0x100000002)` (fire-and-forget) or
   `0x70b850(S+0x10,conn,R64(S+8),S,0,+inf)` (full sync). The helper must not
   hold the connection send lock.
4. Only single-thread fallback: write the frame directly to the socketpair
   (fds 3/6). Encoder wire buffer starts at `enc+0x10` (16-byte header: u16 0,
   u16 name, u32 0, u64 destID), then the 8-byte sync ID at `enc+0x20`. Layout
   inferred from 0x710dc0/0x711420, **not fully verified**.
5. If 0x70b210 still hangs from a clean thread, suspect `[conn+0x30]` /
   `[conn+0x40]` wake objects or a wrong `conn` (conn+0x21==1 is weak; also
   check `R64(conn+0x30)` points into module data).
