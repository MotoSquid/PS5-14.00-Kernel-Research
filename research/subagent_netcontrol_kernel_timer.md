# Kernel-context timers that use/free `so_peer` (+0x448) — 14.00 audit

Follow-up to `research/subagent_netcontrol_siblings.md`,
`research/subagent_netcontrol_probe_design.md`. Image:
`dump/kernel_1400/kernel_1400.elf` (Sep 9 2026). Static analysis only.
Channel layout used throughout: socket A (`so`) has `so_peer` at `+0x448`,
`so_peerfd` at `+0x444`, embedded `struct callout` at `+0x450` (zone
`0xffffffff837b0af8`, object size `0x568`).

**Three corrections to the existing notes:**

1. The `cmd 0x20000024` delay field is **microseconds, not milliseconds**.
   `0x807389d9..0x80738a0f` computes
   `sbt = floor(field * hz / 10^6) * sbt_per_tick`
   (magic `0x431bde82d7b634db`, `shr 18` = divide by 10^6) and passes
   `flags = 0x100` = **`C_HARDCLOCK`** (not `C_ABSOLUTE`; see
   `sys/sys/callout.h`: `C_ABSOLUTE = 0x0200`). So the delay is
   `max(field_us, 1 tick)` absolute, aligned to the hardclock grid.
   The old "ms" label is 1000× off, and sub-ms values collapse to one tick.
2. `sodealloc` **does** drain the callout on the socket it frees
   (`0x80710920 call callout_drain(L+0x450)`), so the callout's *own
   argument* is protected against free while the callback runs. The
   unprotected object is the **peer captured inside the callback**.
3. Every `callout_init` in this kernel sets `c_cpu = timeout_cpu`
   (`0x80dc3ef8 mov eax,[0xffffffff83fc6048]`), i.e. the boot CPU **0**.
   `callout_reset_*` with `cpu = -1` keeps that CPU. So the netcontrol
   callout and all TCP timers execute on CPU 0's `clock (0)` ithread —
   outside the WebContent cpuset (`{9,11,13,14,15}` per `AGENT.md` §11.4),
   which makes cross-CPU races with our syscalls real without affinity hacks.

---

## 1. Inventory: what runs in kernel context and touches the peer block

Direct call sites were enumerated with capstone over the whole text segment,
plus the Ghidra call graph (`dump/ghidra_out/functions_full.csv`).

### 1.1 Callout handlers that reach `sorwakeup`/`sowakeup`/`sodealloc`

`callout_reset_sbt_on` is `0xffffffff80dc3280` (141 direct call sites). The
`func` argument is a thunk in `0xffffffff80469xxx..8046dxxx`; each thunk is
`e9 rel32` to the real handler. Resolved handlers that reach a socket peer
block or a socket free:

| timer type (case) | thunk | handler | reaches |
|---|---|---|---|
| `TT_2MSL` (`0x80529ec1`) | `0x80469af0` | **`0x805293c0`** | `tcp_close 0x80cea980` → `soisdisconnected 0x807160c0` → `sorwakeup/sowakeup` → `0x80b2d650`; then `sodealloc 0x807107c0` |
| `TT_KEEP` (`0x80529ef8`) | `0x80469af8` | **`0x80529560`** | `tcp_drop 0x80cea7a0` → `tcp_close` (same as above) |
| `TT_PERSIST` (`0x80529ede`) | `0x80469b00` | **`0x80529830`** | `tcp_drop` → `tcp_close` |
| `TT_REXMT` (`0x80529f79`) | `0x80469b08` | **`0x80529a30`** | `tcp_drop` → `tcp_close` |
| `TT_DELACK` (`0x80529e5a`) | `0x80469ae8` | `0x80529300` | only `tfb_tcp_output`; no peer/free |

The two `callout_reset_sbt_on` call sites inside `tcp_timer_activate` are
`0x80529f30` (already-running branch, cpu `-1`) and `0x80529f72`
(first-arm branch, cpu `0`); both pass `flags = 0x100` (`C_HARDCLOCK`).

Other callout handlers that reach a peer block:

| arming site | thunk | handler | reaches |
|---|---|---|---|
| `0x8054a7cb`/`0x8054adad`/`0x8054b834` (syncache_timer) | `0x80469ca8` | `0x8054b640` | SYN/ACK output path → `0x8083ce30` (ip6_output) → **`0x80ad92e0`** (real `so_peer` consumer) — listener socket only, never frees |
| `0x806af970`/`0x806aff21` (sppp queue timer) | `0x8046a518` | `0x806afc40` | `0x806515f0` → `0x80b2d650`; PPP, no `/dev/ppp` in WebContent |
| `0x80b66b89`/`0x80b66fee` (nd6_lle_event) | `0x8046c600` | `0x80b66d00` | ip6 output → `0x80ad92e0`; eventhandler, not user-armable here |
| `0x80b67979`/`0x80b6a364` (nd6 iflladdr) | `0x8046c608` | `0x80b6a190` | same |
| `0x80ebb837`/`0x80ebd047` (ipfw_expire) | `0x8046d870` | `0x80ebbe60` | `0x8083ce30` → `0x80ad92e0`; needs IPFW state/rules |
| `0x80738a0f` (netcontrol cmd 0x20000024) | `0x8046aa98` | **`0x80738a90`** | `0x80b2d650` directly; reads its peer at `+0x448` |

`0x805292f0` (12 bytes: `jmp 0xffffffff8092f270`) is **`tcp_slowtimo`**
(`tcp_tw_2msl_scan(0)`), reached from the protosw slow timer
(`pfslowtimo`, `pr_slowtimo`), also on CPU 0. `0x8092f270` → `0x8092fa90`
(`tcp_twclose`) → **`0x807107c0 sodealloc` at `0x8092fb2f`**. This is a
second kernel-context free path, but it does not run `0x80b2d7c0` itself.

### 1.2 The only user-armed kernel-context peer users

* `0x80738a90` — netcontrol cmd `0x20000024`, delay µs.
* `0x805293c0` / `0x80529560` / `0x80529830` / `0x80529a30` — TCP
  tt_2msl/keep/persist/rexmt, which call `soisdisconnected(so)` inside
  `tcp_close` (`0x80ceaa2b call 0x807160c0`) before `sodealloc`.
* `0x80ad92e0` is a *third* `so_peer` consumer (capture at `0x80ad93db`,
  write `0x80ad9449 mov word [rbx+0x76],0xa5`, lock `+0xf0`,
  `0x80b2d650`); it is reached from `ip6_output` and the route code in
  **syscall/ICMP context**, not from a timer. Useful as a deterministic
  *use* side, not a timer.

Everything else in §1.1 is either not reachable from WebContent (sppp, ipfw)
or operates on a different object (syncache/nd6 use the listener socket).

---

## 2. The `cmd 0x20000024` callout (`0x80738a90`) in detail

### 2.1 Arming and CPU

```
0x80738999 mov [r15+0x448], r13      ; peer B -> owner A  (fd_a's socket B)
0x807389a3 mov [r13+0x444], eax      ; owner A -> fd_a
0x807389aa mov [r13+0x448], r15      ; owner A -> peer B
0x807389b1 cmp dword [r14+8], 0
0x807389b6 js  skip                  ; -1 => no callout
0x807389c2 lea rdi, [r13+0x450]      ; callout on the SECOND fd's socket
0x807389d3 mov r9d, -1               ; cpu = -1 -> keep c_cpu (0)
0x807389dd..0x80738a07 : sbt = floor(field*hz/1e6)*sbt_per_tick
0x807389f7 mov dword [rsp], 0x100    ; C_HARDCLOCK
0x80738a0f call 0x80dc3280
```

So `netcontrol(if, 0x20000024, {fd_peer, fd_owner, usec}, 0xc)` puts the
callout on `socket(fd_owner)+0x450`, with `owner+0x448 = peer`,
`peer+0x448 = owner`, and `owner+0x444 = fd_peer`. `socreate`
(`0x8070fb20`, callout_init at `0x8070fd03`/`0x80dc3ed0`) gives every callout
`c_cpu = timeout_cpu = 0`; `cpu = -1` keeps it there. The callback therefore
runs on CPU 0's clock ithread, never on the WebContent CPUs.

### 2.2 Body and the window

```
0x80738a9a or byte [rdi+0x12],4       ; owner flag
0x80738aa1 mov rax,[rdi+0x448]       ; peer (first unlocked read)
0x80738aad or byte [rax+0x12],4       ; PEER touched (not yet captured)
0x80738ab1 mov r14,[rbx+0x448]       ; <-- peer captured in r14
0x80738acd call mtx_lock(rbx+0xf0)    ; owner rcv lock
0x80738ad2 test word [rbx+0x178],0x1bc
0x80738aea call 0x80b2d650(rbx, rbx+0x88)   ; <-- WINDOW (knote loop)
0x80738af6/0x80738aff unlock if no knotes
0x80738b09 test byte [rbx+0x10],1     ; owner SS_NOFDREF
0x80738b16 mov word [r14+0x76],0xa5   ; <-- FIRST USE of captured peer
0x80738b26 call mtx_lock(r14+0xf0)
0x80738b44 call 0x80b2d650(r14, r14+0x88)  ; if peer sb_flags & 0x1bc
0x80738b59 mov r14,[rbx+0x448]        ; re-read: 0 if sodealloc cleared it
```

The free has to land after `0x80738ab1` and before `0x80738b16`. The only
thing in that interval that can be made long is `0x80b2d650(owner, owner+0x88)`
(`0x8051c080` knote walk), enabled by one `kevent(EV_ADD, EVFILT_READ, fd_owner)`
which sets bit `0x100` of `owner+0x178` (`0x807159b7`). With N knotes the
window is N × (kqueue lock + `kn_fop->f_event`), i.e. hundreds of µs for
N ≈ 10^3.

### 2.3 Does `sodealloc` protect it? (question 2)

`sodealloc` (`0x807107c0`):

```
0x807108a5 lock(global 0xffffffff837c8128)
0x807108b0 cmp dword [rbx+0x444], -1
0x807108ba jne 0x807108cb
0x807108bc mov rdi,[rbx+0x448]       ; +0x444 == -1: peer is the callout owner
0x807108cb add rdi,0x450
0x807108d6 call 0x80dc3810           ; callout_stop(rdi+0x450), esi=0  (NO drain)
0x807108db mov rax,[rbx+0x448]
0x807108ea mov qword [rax+0x448],0   ; clear peer's back-pointer
0x807108fc mov qword [rbx+0x448],0
0x8071090d unlock(global)
0x80710912 lea rdi,[r14+0x450]       ; r14 == rbx in BOTH branches
0x80710920 call 0x80dc3810, esi=1    ; callout_drain(rbx+0x450)
```

Consequences:

* **Freeing the callout owner** (`rbx` owns the running callout,
  `rbx+0x444 != -1`): the unconditional `callout_drain(rbx+0x450)` sees
  `cc_exec_curr == callout` and sleeps on `cc_exec_waiting` until the
  callback returns (`_callout_stop_safe`, `CS_DRAIN` path). **No UAF of
  the callback argument; the close blocks.**
* **Freeing the peer** (`rbx+0x444 == -1`, the case created by
  `cmd24(fd_peer, fd_owner, …)`): the stop is issued on
  `[rbx+0x448]+0x450` = the *owner's* callout, but the drain is still on
  `rbx+0x450` (the peer's own idle callout). `callout_stop` on an
  already-executing callback does **not** wait; it only sets
  `cc_exec_cancel`, which is checked *before* `c_func` is invoked. An
  already-running callback continues. If `cc_exec_cancel` is set while
  the callback waits for its `c_lock`, only then is it skipped. → **UAF
  of the captured peer.**
* If the peer's `+0x444` was previously set by an earlier
  `cmd24(_, peerfd)` (it is never reset), the stop is aimed at the peer's
  own (idle) callout and the owner's callback is not stopped at all —
  same UAF, no cancellation risk.

So there is a window, but it is **on the peer, not on the callout
argument**. Timing: the callback is queued on CPU 0 and the field is µs
with `C_HARDCLOCK`; `callout_when` uses
`deadline = last_hardclock + max(sbt, tick_sbt)` and does not add
`tick_sbt` again for `C_HARDCLOCK`, so it fires at the first softclock
tick ≥ that. If the pre-use window is ≥ ~1.5 ticks, closing the peer at
`t_cmd24 + D + tick/2` lands inside it for any hardclock phase φ ∈
`[0, tick)`. That makes the timing deterministic up to scheduler wakeup.

---

## 3. The free side: which kernel context can free a socket?

### 3.1 TCP timers (question 3)

`tcp_timer_activate` is `0x80529e10`. The switch jump table at
`0xffffffff815fadfc` maps timer types 0..4 to cases, and each case loads
the handler thunk:

| type | case | callout offset | thunk → handler |
|---|---|---|---|
| 0 `TT_DELACK` | `0x80529e5a` | `+0x100` | `0x80469ae8` → `0x80529300` |
| 1 `TT_REXMT` | `0x80529f79` | `+0x000` | `0x80469b08` → `0x80529a30` |
| 2 `TT_PERSIST` | `0x80529ede` | `+0x040` | `0x80469b00` → `0x80529830` |
| 3 `TT_KEEP` | `0x80529ef8` | `+0x080` | `0x80469af8` → `0x80529560` |
| 4 `TT_2MSL` | `0x80529ec1` | `+0x0c0` | `0x80469af0` → `0x805293c0` |

Arming: `tcp_usr_connect` (`tcp_timer_activate(TT_KEEP, TP_KEEPINIT)`; source
11.4) and `tcp_usrclosed`/`tcp_timer_*` re-arms. The first-arm path
(`0x80529f4d..0x80529f72`) passes `r9d = 0` (CPU 0); the reset path passes
`r9d = -1`, which keeps `c_cpu`. All five run on CPU 0.

Free path, instruction level:

```
0x805293c0 (TT_2MSL)
  0x8052948e imul edx,eax             ; TP_MAXIDLE = t_keepcnt * t_keepintvl
  0x80529491 cmp ecx,edx              ; ticks - t_rcvtime <= MAXIDLE ?
  0x80529493 jbe 0x805294a2           ; yes: callout_reset(TT_2MSL, MAXIDLE)
  0x80529498 call 0x80cea980          ; no: tcp_close(tp)
0x80529560 (TT_KEEP)   0x80529608 call 0x80cea7a0  ; tcp_drop
0x80529830 (TT_PERSIST)0x80529988 call 0x80cea7a0
0x80529a30 (TT_REXMT)  0x80529b5d call 0x80cea7a0
0x80cea7a0 (tcp_drop)  0x80cea8cf jmp  0x80cea980  ; tail-call tcp_close
0x80cea980 (tcp_close)
  0x80ceaa2b call 0x807160c0         ; soisdisconnected(so): peer use
  0x80ceaa34 test eax,0x8000000      ; INP_SOCKREF ?
  0x80ceaa85 call 0x807107c0         ; sodealloc(so): peer clear + free
```

So a TCP timer **does free the `struct socket`**, in softclock context, not
only the tcpcb. The precondition is `INP_SOCKREF` + `SS_NOFDREF`:
`tcp_usr_close` sets `SS_PROTOREF/INP_SOCKREF` on the last close for a
connection in state ≥ ESTABLISHED; `soclose` sets `SS_NOFDREF` and `sorele`
does not free because `SS_PROTOREF` is set (`sofree 0x80710cc0` early-outs).
The socket survives until a later timer calls `tcp_close`, clears
`SS_PROTOREF` and calls `sodealloc`.

**Making it fast.** `TCP_KEEPINTVL` (512) / `TCP_KEEPCNT` (1024) are
`setsockopt` levels that scale the value by `hz` where applicable
(`TCP_KEEPINIT=128`, `TCP_KEEPIDLE=256`; FreeBSD 11.4 `tcp.h`). `TP_MAXIDLE`
is `keepcnt * keepintvl`; setting both to 1 gives a 1-second MAXIDLE. If the
socket is already in `FIN_WAIT_2` when closed, `tcp_usrclosed` arms
`TT_2MSL` with `TP_MAXIDLE` (source; the arm is the
`callout_reset` at `0x805294ce`). First fire at ~1 s compares
`elapsed <= MAXIDLE` (equal → re-arm, `0x80529493`), second fire at ~2 s
takes `tcp_close` → `sodealloc` in CPU 0 softclock. A 2-second
kernel-context free of a linked socket, repeatable.

`tcp_slowtimo` `0x805292f0` → `tcp_tw_2msl_scan 0x8092f270` →
`tcp_twclose 0x8092fa90`; the latter also tests `INP_SOCKREF`
(`0x8092fac2`) and calls `sodealloc` at `0x8092fb2f` — a second
kernel-context free (TIME_WAIT/tcptw objects).

### 3.2 Does `sodealloc`'s peer clear race with an in-flight `0x80b2d7c0`?

Yes. `sodealloc(P)` writes `[P+0x448]+0x448 = 0` under the netcontrol
global `0x837c8128`, but every `so_peer` consumer reads the field
**without that lock**:

```
0x80b2d7c0 (sorwakeup)
  0x80b2d7d1 mov rbx,[rdi+0x448]      ; capture, no lock
  0x80b2d7f0 call 0x80b2d650          ; window
  0x80b2d82f mov word [rbx+0x76],0xa5
0x80b2d5a0 (sowwakeup)
  0x80b2d5b1 mov rbx,[rdi+0x448]
  0x80b2d5d0 call 0x80b2d650
  0x80b2d60f mov word [rbx+0x76],0xa5
```

There is no common lock between the clear (`0x837c8128`, held only by
`sodealloc`/`cmd24`) and any reader. `sodealloc` also waits only for the
callout it stops/drains, not for an arbitrary `0x807160c0`/`0x80b2d7c0`
pass that already copied the pointer.

---

## 4. Ranked kernel-context triggers

All assume `cmd24(fd_peer, fd_owner, ...)`: the **second** fd's socket owns
the callout; the **first** is the peer stored in `owner+0x448`.

### Rank 1 — kernel timer uses peer U, our thread frees U (TCP 2MSL + `shutdown(U)`)

No `+0x444` trick needed; the free is inside the kernel timer, the use is
our syscall, and both are on different CPUs by construction.

1. Listener `Ls` on 127.0.0.1; `T=connect(Ls)`; `A=accept(Ls)`; leave `A`
   open so it never sends a FIN. `T` is ESTABLISHED.
2. `socketpair(U,P)`; `netcontrol(1, 0x20000024, {fdU, fdT, -1}, 12)` →
   `T+0x448=U`, `U+0x448=T`, `T+0x444=fdU`; callout not armed.
3. Attach N `EVFILT_READ` kqueues to `U` (windowing for the shutdown path
   below).
4. `shutdown(fdT, SHUT_WR)`; `usleep(20_000)` so the loopback ACK moves `T`
   to FIN_WAIT_2; `setsockopt(fdT, IPPROTO_TCP, TCP_KEEPINTVL=1,
   TCP_KEEPCNT=1)`; `close(fdT)` (`tcp_usr_close` arms `TT_2MSL` with
   MAXIDLE=1 s and sets `INP_SOCKREF`; the socket survives).
5. From ~1.5 s to ~2.5 s hammer `shutdown(fdU, SHUT_RDWR)` in a tight loop.
   Each call runs `0x807139b0 → 0x80b2d870 → 0x80b2d7c0`, captures
   `T` at `0x80b2d7d1`, and spends the knote walk (`0x80b2d7f0`,
   N knotes) before using it at `0x80b2d82f`.
6. At ~2 s the 2MSL timer (`0x805293c0`, CPU 0) calls `tcp_close` →
   `soisdisconnected(T)` → `sodealloc(T)` (`0x80ceaa85 → 0x807107c0`).
   `T+0x444 != -1`, so the stop is aimed at `T+0x450` (idle) and the
   drain at `0x80710912` drains `T+0x450`, not the TCP timer; the clear at
   `0x807108ea` sets `U+0x448=0` and `sodealloc` frees `T`.
7. An in-flight `shutdown` that already captured `T` continues: write
   `0xa5` to freed `T+0x76`, `mtx_lock(T+0xf0)`, optional
   `0x80b2d650(T,T+0x1d0)` — all after `sodealloc` returned.

Why it is real: timer on CPU 0 (`timeout_cpu`), shutdown on CPU 9/11/13/14/15;
the `T+0x444 != -1` branch provably does not stop/drain the 2MSL callout.
Detection is the weak point: the write happens inside our own `shutdown`
syscall, so we cannot reclaim `T` in time. Observable as a panic from the
mutex/buffer on unmapped or reused slab, or by racing a churn thread that
does `socket()/close()` and reading `SO_ERROR` if it wins the slot.

### Rank 2 — netcontrol callout uses peer U, our thread frees U (clean oracle)

The most direct "kernel timer context inside `0x80738a90` using a freed
object", with a repeatable, non-crashing read-out.

1. `socketpair(U,P)`; `T` = any socket (second `socketpair` end is enough).
2. `netcontrol(1, 0x20000024, {fdU, fdT, D}, 12)` with `D = k * (10^6/hz)`
   µs (k ticks, e.g. 2000 µs at hz=1000). `T` owns the callout,
   `T+0x448=U`, `T+0x444=fdU`.
3. Attach thousands of `EVFILT_READ` kqueues to `T` (sets `T+0x178 & 0x100`)
   so `0x80738aea call 0x80b2d650(T,T+0x88)` is long. No data needed.
4. Sleep `D + tick/2` (the C_HARDCLOCK phase argument above), then
   `close(fdU)` — `sodealloc(U)`, `U+0x444 == -1`, stops `T+0x450`
   without draining, clears `T+0x448`, frees `U`.
5. Immediately `R = socket(AF_INET, SOCK_STREAM, 0)` (same zone,
   `M_ZERO`, LIFO on this thread) and `getsockopt(R, SOL_SOCKET,
   SO_ERROR)`.
6. If the callback was between `0x80738ab1` and `0x80738b16`, it writes
   `0xa5` into `R+0x76`; `getsockopt` returns `0xa5` (probe109 oracle).
   With a fresh `R`, `[R+0x178]&0x1bc == 0`, so the callback skips the
   second `0x80b2d650` and only does the 2-byte write + lock/unlock of
   `R+0xf0` — no panic. Reclaim-before-write requires the free+`socket()`
   (~10–20 µs) to fit in the knote walk; use N ≫ 10^2.

Calibration before the free (safe): arm with the same `{fdU, fdT, D}` and
keep both sockets open; poll `getsockopt(fdU, SO_ERROR)` until `0xa5`
appears. This measures the actual fire tick for each `D`, i.e. `hz` and the
hardclock phase, with no free.

### Rank 3 — TCP 2MSL timer uses peer U, our thread frees U (kernel use, clean oracle)

Same setup and link as Rank 1 steps 1–4 (`cmd24(fdU, fdT, -1)`:
`T+0x448=U`, `U+0x448=T`, `T+0x444=fdU`, `U+0x444 == -1`). At ~2 s the
2MSL timer (`0x805293c0`, CPU 0) enters `tcp_close` →
`soisdisconnected(T)` → `sorwakeup(T)`, captures `U` at `0x80b2d7d1` and
walks `T`'s knotes at `0x80b2d7f0`. Our thread sleeps to ~2 s and then
`close(fdU)` + `socket()` reclaim (`R`) while the timer is in that walk.
`sodealloc(U)` with `U+0x444 == -1` stops `[U+0x448]+0x450 = T+0x450`
(the idle netcontrol callout; the TCP timer lives in the tcpcb, not here),
drains only `U+0x450`, and frees `U`; the timer then writes `R+0x76` /
locks `R+0xf0`, read back via `getsockopt(R, SO_ERROR) == 0xa5`.
Widen the timer's `0x80b2d650(T)` walk with knotes on `T` (not `U`).
No in-window wakeup: the sleep has to be aimed at the ~2 s fire.

### Rank 4 — protocol slow timer frees TIME_WAIT sockets

`0x805292f0 tcp_slowtimo → 0x8092f270 tcp_tw_2msl_scan → 0x8092fa90
tcp_twclose → 0x8092fb2f sodealloc`, CPU 0. Frees sockets that are no longer
reachable from a live fd; only relevant as a free side racing a stale
`so_peer` reader. No `+0x448` use in this pass.

---

## 5. Checked and cleared

* **`cmd 0x20000024` callout argument** — `sodealloc(owner)` drains
  `owner+0x450` (`0x80710912`, `CS_DRAIN`) and sleeps until the callback
  returns. A close during the callback blocks; no UAF of the argument.
* **Quiescent peer link** — `sodealloc` clears both directions
  (`0x807108ea`, `0x807108fc`) before `so_dtor`; a dangling `+0x448` cannot
  arise from a free that goes through `sodealloc`. Every fd-bearing socket
  is freed only through `sodealloc`; `so_dtor` (`0x80710020`) is also called
  directly by the `socreate`/`sonewconn` failure paths (`0x8070fb20`,
  `0x807101a0`), i.e. on sockets that never reached userland and cannot
  carry a cmd24 link.
* **`sodealloc` early-outs** (`0x8071081b`) leak, never free.
* **kqueue `EVFILT_TIMER`** — callout, but never reads `+0x448`.
* **Sony `EVFILT -15` (`kq hrt`)** — callout `0x8051f960` →
  `taskqueue_enqueue`, task `0x8051f980`; hook/knote only, no socket peer.
  Already closed by `probe104..107`.
* **syncache timer `0x8054b640`** — wakes the listener via
  `ip6_output → 0x80ad92e0`; no free and no cmd24 peer.
* **sppp `0x806afc40`**, **ipfw `0x80ebbe60`**, **nd6 eventhandlers
  `0x80b66d00`/`0x80b6a190`** — not reachable from WebContent (no
  `/dev/ppp`, no IPFW rules, privileged event registration).
* **`0x80ad92e0`** — genuine unlocked `so_peer` consumer (capture
  `0x80ad93db`, write `0x80ad9449`, lock `+0xf0`, `0x80b2d650`), but in
  `ip6_output`/route-change context, not a timer.
* **`free_stack` / `physhm` / `regmgr`** — unchanged, out of scope.

---

## 6. Open/unknown

* `hz` is runtime (`kern.hz`); the delay conversion is µs→ticks. The
  Rank-2 calibration probe measures it exactly (first tick where the
  `0xa5` oracle fires).
* `timeout_cpu == 0` is inferred from `callout_init` loading the global
  `0x83fc6048` and from FreeBSD 11.4 `callout_init`: `c_cpu = timeout_cpu`,
  set once at `SI_SUB_CPU` to the boot CPU. If Sony re-pins the clock
  ithread, the CPU-separation argument weakens but the addresses/ordering
  do not change.
* UMA LIFO reclaim of the `0x568` socket zone is same-CPU, same-thread;
  a `close()`+`socket()` pair must not be preempted between the two
  syscalls.
* The Rank-1 detection needs either a churn/reclaim thread or acceptance
  that success is a panic. Ranks 2 and 3 have the `SO_ERROR == 0xa5`
  oracle because the free+reclaim are both in our thread before the timer
  context performs the peer write.
* Trade-off: Rank 2 is µs-timed and needs no TCP/2 s setup, but relies on
  the hardclock-phase argument (`D + tick/2`) and on the netcontrol callout
  remaining on CPU 0. Rank 3 is a ~2 s blind aim but the free is a real
  kernel-timer free and the window (`T`'s knote walk) can be made large.
