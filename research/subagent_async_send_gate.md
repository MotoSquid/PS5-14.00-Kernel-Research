# Async send gate and `DispatchMessageWhenWaitingForSyncReply` — 14.00 static audit

Read-only static analysis of `dump/libSceNKWebKit.sprx` (PS5 14.00). No hardware
was used for this report. The hardware observations are those supplied by the
parent session and by `research/hardware_results.md` (runs 1455-1491).

Conventions (same as the prior audits):

* module-relative RVA, `base = targets.ap - 0x3145ab0`;
* **`file offset = RVA + 0x4000`** for every LOAD segment used below;
* wire-ID table base **RVA `0x325f5b0`**, file **`0x32635b0`**, 16-byte records;
* `[P]` = proven from the bytes/source, `[I]` = inferred with the reason stated.

WebKit baseline: `WebKit-7616.1.27.211.1` (the branch the prior 0x6a8/0x6b2
audits matched instruction-for-instruction). The source below is from that tag
and is quoted only where the binary agrees with it.

---

## 0. TL;DR / answers

1. **The gate is a receive-side check in the compiled
   `IPC::Connection::processIncomingMessage` path (routine at `0x70c060`; the
   check itself is `0x70cc23..0x70cc96`).** It only rejects messages whose
   *wire header* has bit0 (`DispatchMessageWhenWaitingForSyncReply`) or bit1
   (`...UnboundedSyncReply`) set and whose **receiver-table** record does not
   carry the matching allow-bit. A message with **no header flag is never
   rejected by this gate**; it is queued/dispatched normally. **[P]**

2. The wire table's byte at record **+9** is the allow word:
   * bit0 `0x01` = `AllowedWhenWaitingForSyncReply` (the generated predicate is
     the union of `Synchronous` and the `AllowedWhenWaitingForSyncReply`
     attribute);
   * bit1 `0x02` = `AllowedWhenWaitingForUnboundedSyncReply`;
   * `0x03` = both. **[P]**

3. Of the requested IDs:
   * `0x55a` `WebPageProxy_DidGetImageForFindMatch`: class `0x8a`, allow byte `0x00`
   * `0x59c` `WebPageProxy_SetCursor`: class `0x8a`, allow byte `0x00`
   * `0x6b8` `WebProcessProxy_UpdateBackForwardItem`: class `0x90`, allow byte `0x00`
   * `0x6b0` `WebProcessProxy_GetNotifications`: class `0x90`, allow byte `0x00`
   * `0x6a8`, `0x6b2`, `0x6a3`: class `0x90`/`0x90`/`0x8f`, allow byte `0x00`
   * `0x9a0` `WebPageProxy_HandleSynchronousMessage`: class `0x8a`, allow byte `0x01` (synchronous)
   * **`0x58d` `WebPageProxy_RegisterEditCommandForUndo`: class `0x8a`,
     allow byte `0x01`, asynchronous** — the only non-sync WebPageProxy message
     that is deliverable while the UIProcess is inside a sync reply wait. **[P]**

4. **`conn+0x5c` is not the sync-wait indicator.** It is
   `m_inDispatchMessageMarkedToUseFullySynchronousModeForTesting` (incremented at
   `0x70d80e` for header bit2, tested at `0x70b258`). The real wait is the
   `m_pendingSyncReplies` stack (`conn+0xf0` array / `conn+0xfc` count) on the
   *receiving* (UIProcess) `Connection` plus the `SyncMessageState` of the UI
   run loop. The WebContent cannot clear that by writing its own memory; it can
   only send the expected `SyncMessageReply` (wire `0x790`) if it knows the
   request ID, or let the normal handler return. **[P]** for the field
   identities; **[I]** for the hardware timing.

5. **The options=0 deaths are not gate rejections.** Statically,
   `0x70b210(conn,&enc,0,...)` has no options=0-specific rejection branch; it
   enqueues and returns. The only non-return sites are lock/futex waits, the
   stack canary and CFI. The options=0 death is therefore a send-context /
   lock / thread problem (or a post-delivery effect), not the
   `DispatchMessageWhenWaitingForSyncReply` gate. **[P]** for the code paths,
   **[I]** for the root cause.

6. **Recommended next probe: `0x58d RegisterEditCommandForUndo` with header
   bit0 set (options=1, or manual `0x710ee0(enc,1)` + options=0).** It is
   allowed, asynchronous, needs no fd and no reply, and is dispatched by
   `SyncMessageState::dispatchMessages()` even while the UIProcess is blocked
   in `waitForSyncReply`. It is the clean way to prove that the allowed path
   works on hardware. `0x9a0 HandleSynchronousMessage` is the secondary,
   more useful primitive (same allow bit, but body must start with the 8-byte
   sync request ID; send it non-blocking). **[P]** for the table/handler;
   probe is the next hardware step.

7. **If the UIProcess is in a sync wait that cannot be drained, none of
   0x55a/0x59c/0x6b8/0x6b0 can run during the wait** — a bit0-clear message is
   merely queued in `m_incomingMessages` and is not dispatched until the wait
   ends; a bit0-set message on those IDs is rejected as invalid and terminates
   the WebContent. This is the remaining blocker for the non-allowed handlers.
   **[P]**

---

## 1. The receive-side gate — exact code and rule

### 1.1 The compiled check

The routine at **RVA `0x70c060`** (file `0x710060`) is the single-message
receive path. The flag validation is the sequence below; it is the exact
compiled form of the `processIncomingMessage` check in
`Source/WebKit/Platform/IPC/Connection.cpp`:

```
RVA       bytes (file = +0x4000)        instruction
70cc23    e8 28 3f 00 00               call 0x710b50        ; shouldDispatchMessageWhenWaitingForSyncReply()
70cc28    49 8b 3c 24                  mov  rdi,[r12]       ; rdi = Decoder*
70cc2c    3c 02                        cmp  al,2            ; YesDuringUnboundedIPC?
70cc2e    75 24                        jne  0x70cc54
70cc30    0f b7 47 32                  movzx eax,word [rdi+0x32]   ; message name
70cc34    b9 c2 09 00 00               mov  ecx,0x9c2
70cc39    48 8d 15 70 29 b5 02         lea  rdx,[rip+0x2b52970]    ; 0x325f5b0
70cc40    66 3d c2 09                  cmp  ax,0x9c2
70cc44    0f 42 c8                     cmovb ecx,eax
70cc47    0f b7 c9                     movzx ecx,cx
70cc4a    c1 e1 04                     shl  ecx,4
70cc4d    f6 44 11 09 02               test byte [rcx+rdx+9],2      ; record[+9] & 0x02
70cc52    74 37                        je   0x70cc8b                  ; not allowed -> invalid
70cc54    e8 f7 3e 00 00               call 0x710b50
70cc59    3c 01                        cmp  al,1            ; Yes?
70cc5b    75 3e                        jne  0x70cc9b          ; No -> normal dispatch
70cc5d    49 8b 0c 24                  mov  rcx,[r12]
70cc61    ba c2 09 00 00               mov  edx,0x9c2
70cc66    48 8d 35 43 29 b5 02         lea  rsi,[rip+0x2b52943]    ; 0x325f5b0
70cc6d    0f b7 41 32                  movzx eax,word [rcx+0x32]
70cc71    66 3d c2 09                  cmp  ax,0x9c2
70cc75    0f 42 d0                     cmovb edx,eax
70cc78    0f b7 d2                     movzx edx,dx
70cc7b    c1 e2 04                     shl  edx,4
70cc7e    f6 44 32 09 01               test byte [rdx+rsi+9],1      ; record[+9] & 0x01
70cc83    75 16                        jne  0x70cc9b                  ; allowed -> normal dispatch
70cc85    80 79 40 00                  cmp  byte [rcx+0x40],0       ; Decoder override
70cc89    75 10                        jne  0x70cc9b                  ; override -> normal dispatch
70cc8b    0f b7 f0                     movzx esi,ax
70cc8e    48 89 df                     mov  rdi,rbx
70cc91    e8 7a 01 00 00               call 0x70ce10                 ; dispatchDidReceiveInvalidMessage(conn, name)
70cc96    e9 16 fd ff ff               jmp  0x70c9b1
```

`0x710b50` (file `0x714b50`) is the helper that turns the header flag byte
(`Decoder+0x30`) into the `ShouldDispatchWhenWaitingForSyncReply` value:

```
710b50  0f b6 47 30        movzx eax,byte [rdi+0x30]
710b54  89 c1              mov   ecx,eax
710b56  80 e1 02           and   cl,2
710b59  a8 01              test  al,1
710b5b  b8 01 00 00 00     mov   eax,1
710b60  0f b6 c9           movzx ecx,cl
710b63  0f 44 c1           cmove eax,ecx
710b66  c3                 ret
```

So: header bit0 -> `1 (Yes)`; header bit0 clear + bit1 set -> `2
(YesDuringUnboundedIPC)`; neither -> `0 (No)`. Bits 2/3 are masked out by the
Decoder constructor (`and sil,0xf` at `0x710935`) and are handled later.

`0x70ce10` (file `0x710e10`) is `dispatchDidReceiveInvalidMessage(name)`: it
takes `[conn+0x10]` (the `IPC::Connection::Client*`), allocates a small
completion wrapper containing `{connection, messageName}`, and calls the
client's `didReceiveInvalidMessage` virtual slot. **[P]**

### 1.2 The rule

Let:

```
f  = header flags & 3
r0 = wire_table[name].byte[9] & 1     ; AllowedWhenWaitingForSyncReply
r1 = wire_table[name].byte[9] & 2     ; AllowedWhenWaitingForUnboundedSyncReply
ov = Decoder[+0x40]                   ; m_isAllowedWhenWaitingForSyncReplyOverride
```

Then the receive gate is exactly:

| f (header) | accepted iff | result if not |
|---|---|---|
| `0` (neither bit) | always | normal async queue/dispatch |
| `1` (bit0 / `Yes`) | `r0 != 0` **or** `ov != 0` | `didReceiveInvalidMessage` |
| `2` (bit1 only / `YesDuringUnboundedIPC`) | `r1 != 0` | `didReceiveInvalidMessage` |
| `3` (both) | f is `1` (bit0 wins) -> `r0`/`ov` rule | `didReceiveInvalidMessage` if `r0==0 && ov==0` |

**[P]** (the `test`/branch bytes above; the enum values from `MessageFlags.h`:
bit0 `DispatchMessageWhenWaitingForSyncReply`, bit1
`DispatchMessageWhenWaitingForUnboundedSyncReply`, bit2
`UseFullySynchronousModeForTesting`, bit3 `MaintainOrderingWithAsyncMessages`).

The matching source (7616) is:

```cpp
// Connection::processIncomingMessage(unique_ptr<Decoder> message)
if ((message->shouldDispatchMessageWhenWaitingForSyncReply() == YesDuringUnboundedIPC && !message->isAllowedWhenWaitingForUnboundedSyncReply())
    || (message->shouldDispatchMessageWhenWaitingForSyncReply() == Yes && !message->isAllowedWhenWaitingForSyncReply())) {
    dispatchDidReceiveInvalidMessage(message->messageName());
    return;
}
```

and `Decoder.h`:

```cpp
bool isAllowedWhenWaitingForSyncReply() const
{ return messageAllowedWhenWaitingForSyncReply(messageName()) || m_isAllowedWhenWaitingForSyncReplyOverride; }
bool isAllowedWhenWaitingForUnboundedSyncReply() const
{ return messageAllowedWhenWaitingForUnboundedSyncReply(messageName()); }
```

`Decoder+0x40` is `m_isAllowedWhenWaitingForSyncReplyOverride`:
* the Decoder constructor initializes it to 0 (`mov byte [r14+0x40],0` at
  `0x7108e1`, file `0x7148e1`);
* the reply-decoder builder sets it to 1 after constructing a decoder
  (`mov byte [rax+0x40],1` at `0x710c83`, file `0x714c83`), i.e. a **sync
  reply** is always allowed to dispatch while waiting. **[P]**

For a message arriving from the WebContent, `ov` is 0 (the override is only
set on reply decoders). So the rule for us is simply `r0`/`r1`.

### 1.3 `isSyncMessage()` is a range test, not the allow bit

The async/sync decision in `Connection::dispatchMessage(unique_ptr)` is made at
**RVA `0x70d849`** (file `0x711849`):

```
70d849  4d 8b 3e                 mov  r15,[r14]          ; decoder
70d84c  88 45 af                 mov  [rbp-0x51],al      ; saved conn+0x62
70d84f  66 41 81 7f 32 05 09     cmp  word [r15+0x32],0x905
70d856  72 64                    jb   0x70d8bc          ; name < 0x905 -> async
...
70dad1 ...                       ; name >= 0x905 -> decode sync ID, [client vtable+0x18] (didReceiveSyncMessage)
```

So in this build:

```
isSyncMessage(name)  ==  (name >= 0x905)
```

and every record `0x905..0x9c2` is synchronous. This is why `0x58d`
(allow byte `0x01`) is **not** treated as sync, while `0x9a0` is. **[P]**

### 1.4 What "invalid" does in the UIProcess

The UIProcess's `IPC::Connection::Client` is `WebProcessProxy`. Its
`didReceiveInvalidMessage` (source 7616) is:

```cpp
void WebProcessProxy::didReceiveInvalidMessage(IPC::Connection& connection, IPC::MessageName messageName)
{
    logInvalidMessage(connection, messageName);
    WebProcessPool::didReceiveInvalidMessage(messageName);
#if ENABLE(IPC_TESTING_API)
    if (connection.ignoreInvalidMessageForTesting())
        return;
#endif
    terminate();          // kill the WebContent
    didClose(connection);
}
```

`dispatchDidReceiveInvalidMessage` uses `dispatchToClient`, i.e. the callback
runs on the **UIProcess main run loop**, not on the IPC thread. That is the key
to the hardware wedge: if the UI main thread is blocked inside
`waitForSyncReply` (a nested run loop that is servicing a UI->WebContent sync
request), the invalid-message callback and `terminate()` cannot run until the
wait ends. The WebContent can therefore survive long enough to finish its JS
while the UIProcess appears hung. **[P]** for the source/path; **[I]** for the
hardware mapping.

### 1.5 `conn+0x22` and why WebContent `options=1` always sets bit0

`Connection::sendMessage` (source 7616) does:

```cpp
if (sendOptions.contains(SendOption::DispatchMessageEvenWhenWaitingForSyncReply)
    && (!m_onlySendMessagesAsDispatchWhenWaitingForSyncReplyWhenProcessingSuchAMessage
        || m_inDispatchMessageMarkedDispatchWhenWaitingForSyncReplyCount))
    encoder->setShouldDispatchMessageWhenWaitingForSyncReply(Yes);
else if (sendOptions.contains(SendOption::DispatchMessageEvenWhenWaitingForUnboundedSyncReply))
    encoder->setShouldDispatchMessageWhenWaitingForSyncReply(YesDuringUnboundedIPC);
```

The compiled form is `0x70b292..0x70b2bc`:

```
70b292  41 f6 c4 01        test r12b,1              ; options bit0
70b296  74 10              je   0x70b2a8
70b298  41 80 7e 22 01     cmp  byte [r14+0x22],1   ; m_onlySendMessages...
70b29d  b0 01              mov  al,1
70b29f  75 0f              jne  0x70b2b0            ; flag false -> set bit0
70b2a1  41 83 7e 58 00     cmp  dword [r14+0x58],0  ; m_inDispatchMessageMarked...
70b2a6  75 08              jne  0x70b2b0
70b2a8  b0 02              mov  al,2
70b2aa  41 f6 c4 02        test r12b,2              ; options bit1
70b2ae  74 0c              je   0x70b2bc            ; neither -> no header bit
70b2b0  49 8b 7d 00        mov  rdi,[r13]
70b2b4  0f b6 f0           movzx esi,al
70b2b7  e8 24 5c 00 00     call 0x710ee0            ; or/and the wire flag byte
```

`conn+0x22` is `m_onlySendMessagesAsDispatchWhenWaitingForSyncReplyWhenProcessingSuchAMessage`.
It is set to **true** only in the UIProcess's
`WebProcessProxy::connectionWillOpen` (source 7616):

```cpp
connection.setOnlySendMessagesAsDispatchWhenWaitingForSyncReplyWhenProcessingSuchAMessage(true);
```

The WebContent's `WebProcess::initializeConnection` never calls it. Therefore on
the WebContent->UIProcess connection `conn+0x22 == 0`, and `options=1`
**always** sets header bit0. **[P]** (prior audit `subagent_diddestroyframe.md`
§7.2 reached the same conclusion; the binary bytes above confirm it).

Consequence: on `0x55a/0x59c/0x6b8/0x6b0/0x6a8/0x6b2/0x6a3`, `options=1` sets a
flag the receiver considers illegal, and the UIProcess calls
`didReceiveInvalidMessage`. That is the "returns/enqueues but the UIProcess
wedges or terminates the WebContent" hardware result. **[P] + [I]**

---

## 2. Wire-ID table at `0x325f5b0` (file `0x32635b0`)

### 2.1 Record layout

16 bytes per record, indexed directly by wire message name:

| offset | size | field |
|---|---|---|
| `+0x0` | u64 | pointer to the message-name string (`R_X86_64_RELATIVE`; raw file is 0) |
| `+0x8` | u8 | **receiver class** (`messageReceiverName`): `0x8a` WebPageProxy, `0x8f` WebProcessPool, `0x90` WebProcessProxy, `0x89` WebPage, `0xa2` IPC stream/reply, ... |
| `+0x9` | u8 | **allow/flags word** (see below) |
| `+0xa..+0xf` | 6 bytes | zero in every real record `0..0x9c2` |

Equivalently the u16 at `+0x8` is `class | (flags << 8)` (e.g. `0x018a` for
`0x9a0`, `0x0190` for `WebProcessProxy_ShouldTerminate`). The send side reads
the word at `+0x8` only to compare the low byte with `0xa2` in the 0x9c2 wrap
check (`0x70b279`: `cmp byte [rcx+rdx+8],0xa2`). **[P]**

Flags byte at `+0x9`:

| bit | value | meaning |
|---|---|---|
| 0 | `0x01` | `messageAllowedWhenWaitingForSyncReply(name)` — true for every synchronous message and for the explicit `AllowedWhenWaitingForSyncReply` attributes |
| 1 | `0x02` | `messageAllowedWhenWaitingForUnboundedSyncReply(name)` — the `...DuringUnboundedIPC` attributes |
| 2..7 | — | never set in the real table |

Distribution over real records `0x000..0x9c2`: 3403 records `0x00`, 671 `0x01`,
18 `0x02`, 1 `0x03` (the `0x204/0x23xx` entries beyond ~`0x9c2` are unrelated
rodata). The `0x02` entries are exactly the four
`*DuringDOMPrintOperation` WebPage messages; the `0x03` entry is
`WebPage_TestProcessIncomingSyncMessagesWhenWaitingForSyncReply`
(synchronous **and** unbounded-allowed). This agrees with `WebPage.messages.in`
and `WebPageProxy.messages.in`. **[P]**

### 2.2 Requested IDs — raw bytes and decode

All raw records are `00*8 <class> <flags> 00*6`.

| ID | file offset | class | flags | name | deliverable while UI waits? |
|---|---|---|---|---|---|
| `0x55a` | `0x3268b50` | `0x8a` | `0x00` | `WebPageProxy_DidGetImageForFindMatch` | **no** (bit0-clear -> queued only; bit0-set -> invalid/terminate) |
| `0x58d` | `0x3268e80` | `0x8a` | `0x01` | `WebPageProxy_RegisterEditCommandForUndo` | **yes** (allowed async) |
| `0x59c` | `0x3268f70` | `0x8a` | `0x00` | `WebPageProxy_SetCursor` | **no** |
| `0x6a3` | `0x3269fe0` | `0x8f` | `0x00` | `WebProcessPool_HandleMessage` | **no** |
| `0x6a8` | `0x326a030` | `0x90` | `0x00` | `WebProcessProxy_DidDestroyFrame` | **no** |
| `0x6b0` | `0x326a0b0` | `0x90` | `0x00` | `WebProcessProxy_GetNotifications` | **no** |
| `0x6b2` | `0x326a0d0` | `0x90` | `0x00` | `WebProcessProxy_PostMessageToRemote` | **no** |
| `0x6b8` | `0x326a130` | `0x90` | `0x00` | `WebProcessProxy_UpdateBackForwardItem` | **no** |
| `0x9a0` | `0x326cfb0` | `0x8a` | `0x01` | `WebPageProxy_HandleSynchronousMessage` | **yes, if sent as sync with an ID** |
| `0x5c5` | `0x3269200` | `0x89` | `0x02` | `WebPage_BeginPrintingDuringDOMPrintOperation` | wrong direction (WebPage receiver) |
| `0x629` | `0x3269840` | `0x89` | `0x01` | `WebPage_ReapplyEditCommand` | wrong direction |
| `0x9b1` | `0x326d0c0` | `0x89` | `0x03` | `WebPage_TestProcessIncomingSyncMessagesWhenWaitingForSyncReply` | wrong direction |
| `0x9bc` | `0x326d170` | `0x8f` | `0x01` | `WebProcessPool_HandleSynchronousMessage` | sync; needs ID |
| `0x9bf` | `0x326d1a0` | `0x90` | `0x01` | `WebProcessProxy_ShouldTerminate` | sync; needs ID |

Example raw records:

```
0x55a  file 0x3268b50: 00 00 00 00 00 00 00 00 8a 00 00 00 00 00 00 00
0x58d  file 0x3268e80: 00 00 00 00 00 00 00 00 8a 01 00 00 00 00 00 00
0x59c  file 0x3268f70: 00 00 00 00 00 00 00 00 8a 00 00 00 00 00 00 00
0x6a8  file 0x326a030: 00 00 00 00 00 00 00 00 90 00 00 00 00 00 00 00
0x9a0  file 0x326cfb0: 00 00 00 00 00 00 00 00 8a 01 00 00 00 00 00 00
```

**[P]**

### 2.3 Every non-zero allow record in the real table

The complete list of records `0x000..0x9c2` with `+9 != 0` that are relevant to
the UIProcess bridge:

| IDs | flags | direction / note |
|---|---|---|
| `0x58d` | `0x01` | **WebPageProxy async, allowed** — the useful one |
| `0x629`, `0x692` | `0x01` | WebPage (`0x89`) — WebContent receiver, wrong direction from WebContent |
| `0x5c5`, `0x5d4`, `0x5ec`, `0x628` | `0x02` | WebPage (`0x89`) unbounded — wrong direction |
| `0x9b1` | `0x03` | WebPage (`0x89`) sync+unbounded — wrong direction |
| `0x98f..0x9b0`, `0x9b2..0x9c2` | `0x01` | all synchronous (class 0x8a/0x8b/0x8f/0x90/0x8e/...), including `0x9a0`, `0x9bc`, `0x9bd..0x9bf` |

There is **no** async, non-sync WebPageProxy/WebProcessProxy/WebProcessPool
message with an allow bit other than `0x58d`. This is the central constraint:
the allowed bit is a property of the receiver's generated table, not something
the sender can choose. **[P]**

### 2.4 What "deliverable while the UI is waiting" means

`Connection::processIncomingMessage` (source 7616) does, in order:

```cpp
if (message->messageName() == SyncMessageReply) { processIncomingSyncReply(...); return; }
if (!MessageReceiveQueueMap::isValidMessage(*message)) { dispatchDidReceiveInvalidMessage(...); return; }
...
if (auto* receiveQueue = m_receiveQueues.get(*message)) { receiveQueue->enqueueMessage(...); return; }
...
if ((bit1 && !allowedUnbounded) || (bit0 && !allowed)) { dispatchDidReceiveInvalidMessage(...); return; }
if (m_syncState->processIncomingMessage(*this, message)) return;   // diverted while waiting
enqueueIncomingMessage(...);                                       // ordinary async queue
```

`SyncMessageState::processIncomingMessage` returns true only for header bit0
(`Yes`, or bit1 when unbounded IPC is active). `waitForSyncReply` calls
`m_syncState->dispatchMessages()` at the top of every loop iteration (and the
divert also signals the wait semaphore), so a bit0 message is dispatched **on
the waiting UI thread** while the wait is outstanding. A header-0 message is
not diverted; it stays in `m_incomingMessages` until the UI main loop returns
from the wait. **[P]** (source + the `0x70cc` gate; the `dispatchMessages`
path is `SyncMessageState::dispatchMessages`).

Therefore:

* `0x55a`, `0x59c`, `0x6b8`, `0x6b0`, `0x6a3`, `0x6a8`, `0x6b2`:
  * header 0: **queued, not dispatched during the wait**;
  * header bit0 (options=1): **invalid -> terminate**;
  * header bit1 (options=2): **invalid -> terminate**.
* `0x58d`: header bit0 (options=1 or manual `0x710ee0(enc,1)`) -> **allowed,
  diverted, dispatched during the wait**; header 0 -> queued (dispatched after
  the wait).
* `0x9a0` (and the rest of `0x98f..0x9c2`): header bit0 -> **allowed, treated
  as synchronous (`name >= 0x905`), dispatched during the wait**. The body must
  begin with the 8-byte sync request ID that `dispatchSyncMessage` decodes, and
  the handler will send a reply; we do not have to wait for it.

---

## 3. Why the options=0 sends die

### 3.1 `0x70b210` has no options=0 rejection branch

The full send path was decoded in `subagent_sync_9a0.md` and re-checked here:

* `0x70b236`: `[conn+0x21] == 1` (connected) else return 1;
* `0x70b24b`: `isMainThread()`; if false -> normal path;
* `0x70b258`: `[conn+0x5c] == 0` -> normal path (no 0x9c2 wrap);
* `0x70b292..0x70b2bc`: options bit0/bit1 -> `0x710ee0` (header flags);
* `0x70b2c7`: acquire `conn+0xb0` (outgoing queue lock), enqueue into
  `conn+0xb8/c0/c8/d0`, zero the caller's `Encoder*` at `0x70b59c`;
* `0x70b600`: release `conn+0xb0`;
* `0x70b65a`: wake decision (`queue was empty` or `flags bit32`), then
  `0x70b673 -> 0x70b783` (`xor r13d,r13d`) and `ret` with `eax=0`.

The only non-return sites after the enqueue are the lock/futex waits
(`0x70b7fb`, `0x70b80e/0x70b81b`, `0x70b82a` and the `0x1004f90/0x1005150`
futex helpers), the stack canary (`0x70b83a`), and the CFI `ud2` sites
(`0x70b841..0x70b847`). There is **no options=0-specific branch** and no
"invalid message" path in `0x70b210`. A plain options=0 send that reaches the
enqueue returns. **[P]**

So the hardware "options=0 dies 4/4 before `POC_RESULT`" cannot be the receive
gate. Candidate causes, in order of likelihood:

1. **Send-context lock/thread.** The ROP is executing on a thread that already
   holds, or cannot acquire, one of the connection locks (`conn+0xb0` outgoing,
   `[conn]` refcount, `conn+0x40` client/queue lock), or it is running on the
   IPC thread that is supposed to drain the same queue. The watchdog then
   kills the renderer with the memory banner. **[I]**
2. **Post-send return path.** The encoder was enqueued, but the ROP/harness
   does not return to the JS probe (stack pivot / no clean return), so no
   `POC_RESULT` is written even though the send itself succeeded. **[I]**
3. **Handler effect.** If the message *was* dispatched, the handler could
   terminate the WebContent (e.g. `MESSAGE_CHECK` or an app callback). For
   `0x6a3` this is plausible; for a handler that only touches WebKit state
   (and not the app client) it is not.
   **[I]**

The important negative result is that the options=0 failure is **not** the
`DispatchMessageWhenWaitingForSyncReply` check. Do not "fix" it by adding
options=1; that is precisely the shape that trips the check.

### 3.2 `conn+0x5c` is not the wait indicator

Prior audits labelled `conn+0x5c` as "waiting for a sync reply". The code says
otherwise:

* `Connection::dispatchMessage(unique_ptr)` at `0x70d7fe` tests the decoder's
  header bit2 (`UseFullySynchronousModeForTesting`), then `0x70d80e`
  `inc dword [rbx+0x5c]`, and decrements it after the handler;
* `0x70b258` tests the same dword to decide whether to wrap an async send into
  the `0x9c2 WrappedAsyncMessageForTesting` sync send.

That field is `m_inDispatchMessageMarkedToUseFullySynchronousModeForTesting`.
`conn+0x5c == 0` therefore only proves "we are not inside a
fully-synchronous-testing message"; it says nothing about a pending sync reply.
**[P]**

The real sync-wait state is:

* `m_pendingSyncReplies`: a `Vector<PendingSyncReply>` at `conn+0xf0`, count at
  `conn+0xfc` (24-byte entries; `inc dword [r14+0xfc]` at `0x70b949`);
* `m_syncReplyStateLock` at `conn+0xe8`, `m_shouldWaitForSyncReplies` at
  `conn+0x23`;
* the waiting semaphore in `Connection::SyncMessageState`, a per-dispatcher
  singleton (`SyncMessageState::get(dispatcher)`), not a per-connection field.

For a UIProcess that is blocked waiting for a reply from the WebContent, all of
this lives in **UIProcess memory**. The WebContent can read only its own
`conn`; it cannot observe the UI's `m_pendingSyncReplies` or `SyncMessageState`.
**[P]**

### 3.3 Can the wait be drained from WebContent?

Not by writing WebContent memory. The only WebContent-side actions that end the
UIProcess wait are:

1. **Send the expected `SyncMessageReply`.** Wire name `0x790`
   (`SyncMessageReply`, class `0xa2`), destination ID = the UI's pending sync
   request ID. `processIncomingMessage` handles `0x790` **before** the flag
   gate, so it is always accepted. The ID is the 8-byte value that the UI
   appended to the sync request body; the WebContent's
   `dispatchSyncMessage` decodes it into a local `SyncRequestID`
   (`0x70d863..0x70d8b5`) before calling the handler. If the ROP can read that
   stack slot (or the handler's `Decoder`), it can build a 0x790 reply with
   `0x710dc0(enc, 0x790, syncRequestID)` and enqueue it. This is the only
   prompt way to clear the wait. **[P]** for the mechanism; **[I]** that the
   hardware path exposes the ID.
2. **Return normally from the sync handler.** `dispatchSyncMessage` calls
   `sendSyncReply` when `didReceiveSyncMessage` returns false
   (`0x70db2b: 0x70b210(conn,&reply,0,0)`), and the generated handler sends its
   own reply otherwise. If the ROP can unwind back into the handler, the wait
   drains with no extra message. **[P]**
3. **Wait for the UI's timeout.** `waitForSyncReply` has a finite `Timeout` in
   some callers; generated senders often use `Timeout::infinity()`. Not
   reliable. **[P]/[I]**
4. **Send an allowed bit0 message.** This does not drain the wait, but it *is*
   dispatched by `dispatchMessages()` during the wait. That is the `0x58d` /
   `0x9a0` route. **[P]**

Pumping a run loop in the WebContent does nothing to the UIProcess wait.

### 3.4 The `0x70b850` trap at `0x70bcfb` (for completeness)

`0x70b850` is the sync send/wait helper. After it pushes/enqueues the sync
request it does (RVA `0x70ba81`, file `0x70fa81`):

```
70ba81  41 8b 86 fc 00 00 00   mov  eax,dword [r14+0xfc]   ; m_pendingSyncReplies.size()
70ba88  48 85 c0               test rax,rax
70ba8b  0f 84 6a 02 00 00      je   0x70bcfb                ; int3/ud2
70ba91  49 8b 8e f0 00 00 00   mov  rcx,[r14+0xf0]
70ba98  48 8d 04 40            lea  rax,[rax+rax*2]
70ba9c  80 7c c1 f8 01         cmp  byte [rcx+rax*8-8],1
```

So the hardware `conn+0xfc == 0` -> `0x70bcfb` is an assertion on the pending
sync-reply stack, not a timeout. Calling `0x70b850` without a live
`PendingSyncReply` is always invalid. This is why the sync lane (including the
one-call `0x914810`) traps and why the next probe must not use it. **[P]**

---

## 4. Recommended next handler and exact send shape

### 4.1 Primary: `0x58d WebPageProxy_RegisterEditCommandForUndo`

Why this one:

* record `0x58d`: class `0x8a` (WebPageProxy), allow byte `0x01`
  (`AllowedWhenWaitingForSyncReply`), **not** synchronous (name < 0x905);
* body is simple and fully attacker-shaped: `uint64_t commandID` + `String
  label` (no fd, no ShareableBitmap, no UserData, no reply);
* the handler at `0x512900` decodes the two fields and calls
  `WebPageProxy::registerEditCommandForUndo` (`0x4087f0 -> 0x78b650 ->
  0x752790`). Source 7616 is:
  ```cpp
  void WebPageProxy::registerEditCommandForUndo(WebUndoStepID commandID, const String& label)
  { registerEditCommand(WebEditCommandProxy::create(commandID, label, *this), UndoOrRedo::Undo); }
  void WebPageProxy::registerEditCommand(Ref<WebEditCommandProxy>&& commandProxy, UndoOrRedo undoOrRedo)
  {
      MESSAGE_CHECK(m_process, commandProxy->commandID());
      pageClient().registerEditCommand(WTFMove(commandProxy), undoOrRedo);
  }
  ```
  So it allocates a `WebEditCommandProxy` (0x28 bytes) and then calls the
  app-side `PageClient::registerEditCommand` (`[page+0x38]` vtable +0x120 at
  `0x78b6eb`). This is the one caveat: it does reach app UI code. The
  `MESSAGE_CHECK` only checks that the process is alive and that
  **`commandID` is non-zero**; a zero commandID calls
  `markCurrentlyDispatchedMessageAsInvalid()` and the WebContent is terminated.
  Use a non-zero `commandID`. **[P]** for the path/MESSAGE_CHECK; **[I]** for
  the PS5 `PageClient` behavior (outside `libSceNKWebKit`).
* because it is allowed, header bit0 is legal, so it is selected by
  `SyncMessageState::processIncomingMessage` and executed by
  `waitForSyncReply -> dispatchMessages()` while the UIProcess is waiting.
  This is the first handler that does not require the wait to drain. **[P]**

Dispatch proof:

* WebPageProxy normal dispatcher `0x5087e0`; index `0x58d-0x52a = 0x63`;
  table `0x3021398` entry -> `0x509011` -> `call 0x512900`.
* handler `0x512900`: decode u64 at `0x512924..0x512974`;
  `0x708410` String decode at `0x512985`; `0x4087f0` at `0x5129e5`;
  `0x4087f0` is `jmp 0x78b650`; `0x78b650` verifies the WebPageProxy vtable
  `0x31bc240` at `0x78b676` and allocates the step. **[P]**

Exact manual encoder + send (native encoder from module malloc):

```
; pageID = *(u64*)(WebPage + 0x28)   (the same value the 0x577 sender uses)
enc = 0x325e70(0x240)
0x710dc0(enc, 0x58d, pageID)         ; Encoder::Encoder(msg 0x58d, dest pageID)
p   = 0x711420(enc, 8, 8)            ; reserve(8, align 8)
*(u64*)p = 0x1122334455667788        ; commandID (any non-zero u64)
0x708330(enc, &labelString)          ; WTF::String, e.g. "ping"
0x710ee0(enc, 1)                     ; FORCE header bit0 = Dispatch... (allowed)
0x70b210(conn, &enc, 1, 0x100000002) ; options bit0; 0x58d is allowed
; success: *(u64*)S == 0 and conn+0xc0 advanced
```

The `options=1` call is safe here because `0x58d` is an allowed message: the
source `sendMessage` assert `ASSERT(encoder->isAllowedWhenWaitingForSyncReply())`
is satisfied, and the UIProcess gate tests record[+9] bit0 (which is 1). If you
prefer to make the header bit independent of `conn+0x22`, the `0x710ee0(enc,1)`
call already set it; you can then send with options=0 in a release build (the
assert is compiled out) or keep options=1 (idempotent, and assert-safe). **[P]**

Notes:

* **`commandID` must be non-zero.** `registerEditCommand` does
  `MESSAGE_CHECK(m_process, commandProxy->commandID())`; zero calls
  `markCurrentlyDispatchedMessageAsInvalid()` and the UIProcess terminates the
  WebContent after the handler returns. Any non-zero u64 is accepted. **[P]**
* The `0x710ee0(enc,1)` call is optional if you use options=1 on the
  WebContent connection: `conn+0x22` is false there, so options=1 sets bit0.
  It is mandatory only if you deliberately send with options=0. **[P]**
* `0x70b210` with options=0 does not clear bit0 (the `0x710ee0` call is
  skipped when both option bits are clear), and `options&4 == 0` means no
  0x9c2 wrap even if `conn+0x5c != 0`. **[P]**
* Use a **valid non-null** WTF::String for the label. `0x512900` marks the
  decoder invalid if `0x708410` fails; `Connection::dispatchMessage` then calls
  `didReceiveInvalidMessage` and terminates the WebContent. The proven
  `0x708330(enc,&string)` with a real StringImpl ("ping") is valid. **[P]**
* `flags=0x100000002` forces the wake so the message reaches the IPC thread
  even if the outgoing queue was non-empty; the low flag bits are otherwise
  ignored. `flags=0` is also valid if the queue is empty. **[P]**

Minimal probe body / observable:

```
R0  enc = 0x325e70(0x240)                      -> POC_RESULT ctor
R1  0x710dc0(enc, 0x58d, pageID)               -> POC_RESULT enc
R2  0x711420(enc,8,8), write commandID         -> POC_RESULT reserve
R3  0x708330(enc, &labelString)                -> POC_RESULT str
R4  0x70b210(conn, &enc, 1, 0x100000002)       -> POC_RESULT send, *(u64*)S==0
R5  emit a marker and continue JS              -> survival
```

Expected / observable:

* Unlike `0x6a3` + options=1, the UIProcess must **not** call
  `didReceiveInvalidMessage`; the renderer must survive and the marker after
  R4 must print. That alone proves the allowed path on hardware.
* The handler allocates a `WebEditCommandProxy` per call (0x28 bytes plus the label
  String). Repeating the probe N times with distinct `commandID`s and a
  non-trivial label should produce a measurable UIProcess RSS increase; that
  is the secondary handler-ran observable. (Do not use a multi-MB label on the
  first run; keep it small to avoid an unrelated OOM.)
* If the UI is waiting, the handler still runs (dispatched by
  `dispatchMessages`); if it is idle, the diverted message runs on the next
  main-loop turn. Either way no reply is required.

### 4.2 Secondary: `0x9a0 WebPageProxy_HandleSynchronousMessage` (non-blocking)

If the goal is a useful primitive rather than a gate proof, `0x9a0` is also
deliverable while waiting (allow `0x01`, sync `>= 0x905`). The prior
`0x914810`/`0x70b850` probe hung because it used the blocking sync path and the
`0x70bcfb` assert; avoid that entirely:

```
0x70b190(&S, conn, 0x9a0, pageID, &syncID)   ; appends the 8-byte sync ID
enc = *(u64*)S
0x708330(enc, &nameString)                   ; e.g. "probe"
0x71ad10(&nullUserData, enc)                 ; null UserData
0x710ee0(enc, 1)                             ; header bit0 (allowed)
0x70b210(conn, &enc, 0, 0x100000002)         ; no wait, no 0x70b850
```

The UI's `dispatchSyncMessage` decodes the 8-byte ID, calls
`WebPageProxy::didReceiveSyncMessage` -> case `0x9a0` at `0x519597`, which
decodes String + UserData, invokes the native sync-message client (if any),
and sends a reply to `syncID`. The reply arrives on our connection and is
ignored by `processIncomingSyncReply` (no pending request). If no client is
registered, the generated handler still sends an empty reply. This is a
non-blocking way to reach the native bridge; it is riskier than `0x58d` because
the app client may block or act on the string/UserData. **[P]** for the
dispatch; **[I]** for the app behavior.

Other allowed (sync) handlers worth noting, all deliverable with header bit0 and
an 8-byte sync ID: `0x9bc WebProcessPool_HandleSynchronousMessage` (native
bridge), `0x9be WebProcessProxy_RenderTreeAsText` (returns a String; useful only
if you also register a `PendingSyncReply` so you can read the reply),
`0x997 WebPageProxy_CreateNewPage`, and
`0x998 WebPageProxy_DecidePolicyForNavigationActionSync`. These are much larger
surfaces and some call the app; do not use them before the `0x58d` delivery
proof. **[P]** for the table/handler IDs; **[I]** for the app behavior.

### 4.3 If the UI is idle: `0x55a` / `0x59c` shape

With no active UI wait, `0x55a` and `0x59c` are reachable with the plain async
shape (header 0), provided the `options=0` send-context problem is solved:

```
enc = 0x325e70(0x240)
0x710dc0(enc, 0x55a_or_0x59c, pageID)
<bitmap/cursor body per subagent_uiprocess_handlers.md §3.1>
0x70b210(conn, &enc, 0, 0x100000002)   ; header 0, no bit0
```

Do **not** set bit0 for these. If the UI is in a sync wait, they will be
queued (send may still return, but the handler will not run until the wait
drains). If the send still dies at `0x70b210`, that is the independent
send-context problem, not the gate; see §5.

---

## 5. Remaining blocker

**[P]** If the UIProcess is inside `waitForSyncReply` for a request whose reply
the WebContent never sends, then:

* `0x55a`, `0x59c`, `0x6b8`, `0x6b0`, `0x6a3`, `0x6a8`, `0x6b2` **cannot be
  dispatched during the wait** (header 0 -> queued) and **cannot be forced**
  (header bit0/1 -> invalid -> terminate);
* the only handlers that run during the wait are `0x58d` and the allowed
  synchronous set (`0x98f..0x9c2`), plus any message already diverted.

To lift that block, one of these must be true:

1. the exploit path is not inside a UI sync wait (then options=0 on
   0x55a/0x59c should dispatch; the hardware options=0 death is then the
   send-context problem), or
2. the ROP can send `0x790 SyncMessageReply` with the pending sync ID (then
   the wait drains and the queued 0x55a/0x59c dispatches), or
3. only `0x58d` / sync allowed handlers are needed for the next stage.

**[I]** The hardware history (options=1 + wake wedges the UI while the
WebContent keeps running; options=0 dies before `POC_RESULT`) is most
consistent with (1)+(2): the UI main thread is in a sync wait, so the invalid
callback is queued but cannot run, and the WebContent's send call is stuck on
the connection lock/context rather than being rejected. The static code cannot
distinguish "lock deadlock" from "harness did not return"; the `0x58d` probe is
the cheapest way to separate them.

If no handler is deliverable, the async WebContent->UIProcess lane is
**operationally closed** for the non-allowed handlers; the remaining options
are the allowed `0x58d`/sync lane, the kernel surface, or a different
IPC direction.

---

## 6. Address / file-offset quick table

| RVA | file offset | what |
|---|---|---|
| `0x70c060` | `0x710060` | receive routine containing the flag gate |
| `0x70cc23` | `0x710c23` | `call 0x710b50` (gate entry) |
| `0x70cc4d` | `0x710c4d` | `test record[+9],2` (unbounded allow) |
| `0x70cc7e` | `0x710c7e` | `test record[+9],1` (normal allow) |
| `0x70cc85` | `0x710c85` | `cmp Decoder[+0x40],0` (override) |
| `0x70cc8b` | `0x710c8b` | invalid path -> `0x70ce10` |
| `0x70ce10` | `0x710e10` | `dispatchDidReceiveInvalidMessage` |
| `0x710b50` | `0x714b50` | `shouldDispatchMessageWhenWaitingForSyncReply` helper |
| `0x710ee0` | `0x714ee0` | wire-flag setter (`1`=bit0, `2`=bit1) |
| `0x7108e1` | `0x7148e1` | Decoder ctor: `[dec+0x40]=0` |
| `0x710c83` | `0x714c83` | reply decoder: `[dec+0x40]=1` |
| `0x70d849` | `0x711849` | `cmp word [dec+0x32],0x905` (isSync threshold) |
| `0x70b210` | `0x70f210` | `Connection::sendMessage(conn,&enc,options,flags)` |
| `0x70b292` | `0x70f292` | options bit0/bit1 -> header flags |
| `0x70b32f` | `0x70f32f` | 0x9c2 wrap path (calls `0x70b850`) |
| `0x70b591` | `0x70f591` | enqueue + zero caller slot |
| `0x70b65a` | `0x70f65a` | wake decision (bit32 / empty queue) |
| `0x70b850` | `0x70f850` | sync send/wait |
| `0x70ba81` | `0x70fa81` | `cmp conn+0xfc,0` -> `0x70bcfb` |
| `0x70bcfb` | `0x70fcfb` | `int3; ud2` assert landing |
| `0x325f5b0` | `0x32635b0` | 16-byte wire-ID table |
| `0x3264e80` | `0x3268e80` | `0x58d` record (class 8a, allow 01) |
| `0x3264f70` | `0x3268f70` | `0x59c` record (class 8a, allow 00) |
| `0x3264b50` | `0x3268b50` | `0x55a` record (class 8a, allow 00) |
| `0x3266030` | `0x326a030` | `0x6a8` record (class 90, allow 00) |
| `0x32660b0` | `0x326a0b0` | `0x6b0` record (class 90, allow 00) |
| `0x3266130` | `0x326a130` | `0x6b8` record (class 90, allow 00) |
| `0x3268fb0` | `0x326cfb0` | `0x9a0` record (class 8a, allow 01, sync) |
| `0x5087e0` | `0x50c7e0` | WebPageProxy normal dispatcher |
| `0x3021398` | `0x3061398` | WebPageProxy normal case table |
| `0x509011` | `0x50d011` | case `0x58d` |
| `0x512900` | `0x516900` | `WebPageProxy_RegisterEditCommandForUndo` handler |
| `0x4087f0` | `0x40c7f0` | thunk `jmp 0x78b650` |
| `0x78b650` | `0x78f650` | `registerEditCommandForUndo` implementation |
| `0x752790` | `0x756790` | `WebEditCommandProxy` constructor |
| `0x519597` | `0x51d597` | `0x9a0` handler |
| `0x70b190` | `0x70f190` | sync encoder builder (appends 8-byte ID) |

Runtime: add `base = targets.ap - 0x3145ab0` to every RVA.

---

## 7. Sources

* `Source/WebKit/Platform/IPC/Connection.cpp` (WebKit-7616.1.27.211.1):
  `Connection::processIncomingMessage`, `SyncMessageState::processIncomingMessage`,
  `Connection::dispatchMessage(unique_ptr)`, `Connection::sendMessage`,
  `Connection::sendSyncMessage`, `Connection::waitForSyncReply`,
  `Connection::dispatchDidReceiveInvalidMessage`.
* `Source/WebKit/Platform/IPC/Decoder.h`: `isAllowedWhenWaitingForSyncReply`,
  `m_isAllowedWhenWaitingForSyncReplyOverride`.
* `Source/WebKit/Platform/IPC/MessageFlags.h`: `MessageFlags`.
* `Source/WebKit/UIProcess/WebProcessProxy.messages.in`: `DidDestroyFrame` has
  no allow annotation.
* `Source/WebKit/UIProcess/WebPageProxy.messages.in`:
  `RegisterEditCommandForUndo(...) AllowedWhenWaitingForSyncReply`,
  `DidGetImageForFindMatch`, `SetCursor`.
* `Source/WebKit/UIProcess/WebProcessProxy.cpp`: `connectionWillOpen` sets
  `setOnlySendMessagesAsDispatchWhenWaitingForSyncReplyWhenProcessingSuchAMessage(true)`
  (UI side only); `didReceiveInvalidMessage` calls `terminate()`.
* `Source/WebKit/WebProcess/WebProcess.cpp`: `initializeConnection` does not
  set that flag.
* `research/subagent_ipc_sender.md`, `research/subagent_uiprocess_handlers.md`,
  `research/subagent_postmessagetoremote.md`,
  `research/subagent_diddestroyframe.md`, `research/subagent_sync_9a0.md`,
  `research/hardware_results.md` (runs 1455-1491).

---

## 8. PROVEN vs INFERRED summary

**[P]**

* Wire table layout and the `+9` allow bits; the requested IDs' class/allow
  values and raw bytes.
* The receive gate at `0x70cc23..0x70cc96` and its exact accept/reject rule.
* `isSyncMessage(name) == (name >= 0x905)`.
* `Decoder+0x40` is the allowed-when-waiting override, set only for reply
  decoders.
* `conn+0x22` is false on the WebContent connection, so `options=1` always sets
  header bit0.
* `conn+0x5c` is `m_inDispatchMessageMarkedToUseFullySynchronousModeForTesting`,
  not the sync-wait indicator.
* `0x70b210` has no options=0 rejection path; the only non-return sites are
  locks/canary/CFI.
* `0x70b850` asserts a non-empty `m_pendingSyncReplies` (`conn+0xfc`) and traps
  at `0x70bcfb`.
* `0x58d` is the only async WebPageProxy message with allow bit0 and reaches
  the `registerEditCommandForUndo` path `0x512900` (`0x78b650` / `0x752790`).
* `0x55a/0x59c/0x6b8/0x6b0/0x6a3/0x6a8/0x6b2` have allow byte 0 and are not
  deliverable during a UI sync wait; `0x9a0` is deliverable as a sync message.

**[I]**

* The exact hardware reason options=0 does not return (lock/thread vs harness
  return vs post-delivery kill). The static code excludes the gate.
* That the UIProcess is in a sync wait during the exploit; this is inferred
  from the options=1 wedge plus the `dispatchToClient` behavior, not measured.
* That `0x58d` is safe on this app (no UI-client side effect / no crash); the
  handler creates a `WebEditCommandProxy`, but then calls the app's
  `PageClient::registerEditCommand`, so the app's undo manager could still act
  on it.
* That the sync request ID needed to drain the wait is recoverable from the
  ROP's stack/decoder in the hardware path.
