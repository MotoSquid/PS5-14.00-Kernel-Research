# Network / control-path UAF audit — general-malloc target

**Target:** `dump/kernel_1400/kernel_1400.elf` (14.00, Sep 9 2026, `J03984597`).
Unslid text base `0xffffffff80210000`, file offset = VA − base + `0x10000`.
Syscall table `dump/sysent_1400.csv`. Static only; no hardware, no network, no
commits. Probe results quoted are from `research/hardware_results.md` and
`AGENT.md`.

**Question:** reachable UAF of a general-malloc object in the
network/control path, where the freed object is reclaimable with
attacker-controlled bytes and later used (function pointer, list pointer, or a
pointer field that becomes a write).

---

## 0. Verdict

**One live candidate, and it is the same shape as the public 13.60
`aio_multi_wait(mode 0)` primitive:** the Sony `EVFILT -15` (`"kq hrt"`)
one-shot timer hook.

* `kevent(EV_ADD|EV_ONESHOT, filter = -15)` allocates a `0x68`-byte general
  malloc hook and embeds a `struct task` at `hook+0x48` inside it.
* When the timer expires the timer thread calls `hook->fn(hook)` =
  `taskqueue_enqueue(tq, hook+0x48)`. The queued node **is** the hook, and the
  worker later reads `ta_func` / `ta_context` out of the hook.
* `EV_DELETE` / `kqueue_close` runs the detach, which calls
  `sony_timer_cancel(hook)` and then **`free(hook)` unconditionally**. The
  cancel path only unlinks from the Sony timer wheel and pokes flags; it never
  touches the taskqueue. So a task that was enqueued but not yet executed
  survives the free.
* The freed hook is in the **128-byte malloc bucket**, the same bucket as the
  128-byte `IP_MSFILTER` source vector, which is filled verbatim from user
  memory. `hook+0x58` (`ta_func`) and `hook+0x60` (`ta_context`) are inside
  that vector, so reclaim gives a **controlled indirect call with a controlled
  argument**, plus a controlled write of `task->next` (hook+0x48) into the
  taskqueue head.

The previous kqueue lane was closed on the strength of probes 104–107. Those
probes never reclaimed the hook or the knote; they only observed that the event
eventually fires. That observation is equally consistent with the expiry task
running *after* the free on still-intact freed memory, which is exactly the
silent UAF. The lane is therefore **not closed**; it is unproven in both
directions, and the static code is unambiguous.

Everything else examined is either clean, a leak/DoS, or gated on an allocator
failure / privilege (see §3–§4).

---

## 1. The live candidate — Sony `EVFILT -15` hook / taskqueue UAF

### 1.1 Objects and addresses

| Thing | Address / value |
|---|---|
| `sys_kevent` (363) handler | `0xffffffff8051b830` |
| `kqueue_register` | `0xffffffff8051a8b0` (size `0x97b`) |
| filter range check (accepts −33…0) | `0xffffffff8051a8f6`–`0xffffffff8051a900` |
| `ident > 0x7fffffff` reject | `0xffffffff8051a9e0` (`cmp r15,0x7fffffff; ja`) |
| `sysfilt_ops[]` (34 × `{fops,refcnt}`) | `0xffffffff81cd98d0` |
| entry 14 → filter −15 `filterops` | `0xffffffff81cd9bd0` |
| `null_filtops` (stubbed filters incl. `EVFILT_AIO`) | `0xffffffff81cd92f8` |
| −15 attach / detach / event | `0xffffffff8051f790` / `0xffffffff8051f8c0` / `0xffffffff8051f950` |
| callout fn stored in hook+0x30 | thunk `0xffffffff8046daa8` → `0xffffffff8051f960` |
| expiry task fn stored in hook+0x58 | thunk `0xffffffff80472120` → `0xffffffff8051f980` |
| CFI set for the timer-thread call site | `[0x8046E698-0x197*8, 0x8046E698]` (`0x80ced328`) |
| CFI set for the worker task call | `[0x804720D0, 0x80472928]` (`0x806f395e`) |
| Sony timer schedule / cancel / done | `0xffffffff80cecc50` / `0xffffffff80cece10` / `0xffffffff80ced060` |
| timer wheel lock / head | `0xffffffff83f01670` / `0xffffffff83f01678` |
| timer thread (fires the wheel) | `0xffffffff80ced150` |
| `taskqueue_enqueue` / locked insert | `0xffffffff806f3410` / `0xffffffff806f3460` |
| taskqueue worker run loop | `0xffffffff806f3860` |
| taskqueue global used by the filter | `0xffffffff83783970` (`[0x8051f964]`) |

`struct task` is embedded at `hook+0x48` (attach calls
`add rsi, 0x48` before `taskqueue_enqueue`), so:

```
hook+0x00  wheel next        hook+0x30  fn thunk 0x8046daa8 (-> 0x8051f960)
hook+0x08  wheel prev        hook+0x38  fn arg = hook
hook+0x10  expiry (sec)      hook+0x40  flags (bit2 armed, bit3 fired, bit4 cancelled)
hook+0x18  expiry (frac)     hook+0x44  fire counter
hook+0x20  interval sec      hook+0x48  task.ta_link.stqe_next
hook+0x28  interval frac     hook+0x50  task.ta_pending(u16)/priority(u16)
                             hook+0x58  task.ta_func   = thunk 0x80472120 (-> 0x8051f980)
                             hook+0x60  task.ta_context= knote
                             hook+0x70  knote.kn_hook  = hook (opposite direction)
```

### 1.2 Allocator and free site

Attach (`0x8051f790`) copies 16 bytes of timespec from the user pointer
`kn_sdata`, requires the `EV_ONESHOT` status bit (`0x8051f7e2 test byte
[kn+0x3a],0x10`, otherwise `EINVAL` — matches probe93), then:

```
8051f818  lea  rsi, [malloc type @ 0xffffffff81cdb4b0]   ; M_KQUEUE per prior notes
8051f81f  mov  edi, 0x68
8051f824  mov  edx, 2            ; M_WAITOK
8051f829  call malloc            ; -> 0xffffffff80e314c0
8051f851  lea  rdi, [CFI thunk 0xffffffff8046daa8 -> 0x8051f960]
8051f858  lea  rsi, [CFI thunk 0xffffffff80472120 -> 0x8051f980]
8051f862  mov  dword [rax+0x40], edx   ; mode = 1 (one-shot)
8051f865  mov  [rax+0x30], rdi         ; callout fn = 0x8046daa8
8051f869  mov  [rax+0x38], rax         ; callout arg = hook
8051f874  mov  [rax+0x58], rsi         ; task.ta_func = 0x80472120
8051f878  mov  [rax+0x60], rbx         ; task.ta_context = knote
8051f87c  mov  [rbx+0x70], rax         ; knote.kn_hook = hook
8051f88f  call 0x80cecc50             ; schedule
```

The hook stores **CFI thunks**, not the real functions: the timer thread calls
`[hook+0x30]` under a CFI check that accepts only the `task_fn_t` thunk set
around `0x8046daa8`, and the taskqueue worker calls `[hook+0x58]` under a
check that accepts only `[0x804720D0, 0x80472928]`, so a reclaimed
`ta_func` must be a member of that set (e.g. `0x80472120`, which is
`0x8051f980`'s thunk), not an arbitrary text address.

`0x68` bytes is the **128-byte malloc bucket** (same bucket as the
128-byte `IP_MSFILTER` vector; the AGENT.md note records 0x68 → 112 → zone
128).
It is a `M_WAITOK` general malloc, not a UMA zone.

Minimal interval: `tv_sec <= 99`; if `tv_sec == 0`, the fractional field is
clamped to `0x68db8bac710cb` = `2^64/10000` (`0x8051f804`–`0x8051f814`), i.e.
about **100 µs** in the fixed-point timespec this API uses. So an arm→fire
gap of a few hundred µs is reachable.

Detach (`0x8051f8c0`):

```
8051f8d8  rbx = [kn+0x70]             ; hook
8051f8e0  mtx_lock(kq+0x18)
8051f8e8  call 0x80cece10             ; sony_timer_cancel(hook)
8051f8ed  test eax,eax
8051f8ef  je   0x8051f916             ; 0 = was still armed; skip log
8051f8f1  ... log("kq hrt", ...)      ; nonzero = already fired
8051f916  kn_status |= KN_DETACHED
8051f92e  mtx_unlock(kq+0x18)
8051f940  jmp  free                   ; 0xffffffff80e31770  <-- FREE SITE
```

### 1.3 Why the queued task is not cancelled

`sony_timer_cancel` (`0x80cece10`) is a wheel-only operation. Fully
disassembled: it takes `0x83f01670`; if flag bit 2 (armed) is set
(`0x80cece46`) it unlinks the hook from the doubly-linked wheel
(`0x80cece59`–`0x80cececa`) and clears bit 2; if bit 2 is already clear (the
timer fired) it does **not** unlink anything. In both cases it sets bit 4 and
returns a value derived from pre-flag bit 3:

```
80cecf6a  shl  r14d, 0x1c
80cecf6e  sar  r14d, 0x1f     ; -1 if pre-flag bit3 (fired) was set, else 0
```

There is **no `taskqueue_cancel*` call anywhere in cancel or in the detach**.
The taskqueue is a separate priority queue; once `0x8051f960` has run
`taskqueue_enqueue`, the node stays queued until the worker runs it.

The timer thread (`0x80ced150`) one-shot path:

```
80ced28f..80ced304  unlink hook from the wheel
80ced310  eax = [hook+0x40]
80ced313  and eax, ~0xc        ; clear armed(2) + fired(3)
80ced316  or  eax, 8           ; set fired(3)        <-- flag seen by cancel
80ced319  [hook+0x40] = eax
80ced31c  call mtx_unlock(wheel)
80ced321  r14 = [hook+0x30]    ; fn thunk 0x8046daa8, read AFTER the unlock
80ced32b..80ced335  CFI range check (0x8046E698 base, 0x197 entries)
80ced224  rsi = [hook+0x38]    ; arg
80ced228  rdi = hook
80ced22b  call r14             ; -> 0x8051f960 -> taskqueue_enqueue
```

Two consequences:

1. If `EV_DELETE` wins the race between `80ced31c` (unlock) and `80ced22b`
   (call), the timer thread executes a function pointer read from freed memory.
   This window is only a handful of instructions — noted for completeness, not
   the practical path.
2. If it wins after `0x8051f960` has queued the node, the free happens with the
   task still queued. This is the practical window and it is as wide as the
   taskqueue backlog (see §1.6).

### 1.4 The later use (instruction level)

`taskqueue_enqueue` stores the node in a priority queue; the worker loop
`0x806f3860` dequeues and calls it:

```
806f38d5  r13 = [r14]          ; task = tq->head   (r14 = tq)
806f38d8  rax = [r13]          ; task->ta_link.next
806f38dc  [r14] = rax          ; STAILQ_REMOVE_HEAD
806f38e8  eax = [r13+8]        ; ta_pending
806f38ed  [r13+8] = 0
806f390b  call mtx_unlock(tq+0x50)
806f392e  r14 = [r13+0x10]     ; ta_func thunk == hook+0x58
806f395e  cmp ... CFI set [0x804720D0,0x80472928] ...
806f396a  rdi = [r13+0x18]     ; ta_context == hook+0x60
806f396e  esi = ta_pending
806f397a  call r14             ; <-- CONTROLLED CALL, CONTROLLED ARG
```

For the −15 hook this is `0x8051f980(kn)`. That expiry task itself then does:

```
8051f98a  rdi = [kn+0x28]      ; kn_kq  (ta_context = knote)
8051f993  r14 = [kn+0x70]      ; kn_hook = (freed) hook
8051f9a1  mtx_lock(kq+0x18)
8051f9a9  call 0x80ced060      ; reads/writes [hook+0x40] on the freed hook
8051f9ba  inc  qword [kn+0x40]
8051f9be  eax = [kn+0x50]      ; kn_status
8051f9d0  call 0x8051a7e0      ; knote_activate(kn)
```

`0x80ced060` takes the wheel lock and executes
`[hook+0x40] = [hook+0x40] & ~0x18`; a reclaim therefore also receives a
kernel write at `hook+0x40` while the task is in flight.

So there are **three** dangling references after a successful delete:
the `0x68` hook (general malloc, 128 bucket), the knote (`ta_context`, UMA
knote zone), and the queue's node pointer, which still equals `hook+0x48`.

### 1.5 Reclaim plan

**Primary (general malloc, attacker bytes):** `IP_MSFILTER` allocates
`nsrcs * 128` bytes and copies the user source vector into it.

* IPv4 `inp_setmsfilter` `0xffffffff80b1d730`:
  `0x80b1d828 shl rdi,7` / `0x80b1d831 call malloc` (M_WAITOK) /
  `0x80b1d84a call copyin(nsrcs<<7)`.
* IPv6 `ip6_setmsfilter` `0xffffffff80b0f490`: same shape at `0x80b0f595`
  (`malloc`) and `0x80b0f5ae` (`copyin`, via `0x80b0fd60`).
* `nsrcs = 1` → exactly 128 bytes. The vector is freed at the end of the
  `setsockopt`, so the chunk holds user bytes only for the duration of the
  call — it is a **transient** reclaim, as probe103 noted.

Payload layout inside the 128-byte source record:

```
+0x00  0x10 0x02 ...          ; sa_len=16, sa_family=AF_INET (required by parse)
+0x04  any                    ; sin_addr, key for the filter tree
+0x48  0                      ; task.next  (clean queue tail)
+0x50  0                      ; ta_pending
+0x58  <CFI task thunk>       ; ta_func, must be in [0x804720D0,0x80472928]
+0x60  <argument>             ; ta_context
```

The parse only requires the first bytes to look like an IPv4 source
(`0x80b1d730`, `pcVar9[1]==2 && *pcVar9==0x10` in the decompile) and an
existing group membership (probe102: `IP_MSFILTER` edits a membership, it does
not join; join first with `IP_ADD_MEMBERSHIP`).

Because the reclaim is transient, use a **decoy backlog**: if the victim task
sits behind hundreds of already-queued tasks, the worker reaches it hundreds of
µs later, and a tight `setsockopt(IP_MSFILTER)` loop keeps re-installing the
128-byte payload on the same CPU (the hook was freed by our own `EV_DELETE`, so
the per-CPU 128 bucket hands the same chunk to the next `malloc(128)` on that
CPU, LIFO). The worker's `ta_func`/`ta_context` read at `0x806f392e/0x806f396a`
then lands inside one of those windows.

**Fallbacks if a persistent 128-byte user buffer is wanted:**
`uipc_bindat` allocates `malloc(sa_len-1)` (`0x80b9cbc9`, up to `0x69` bytes →
128 bucket) and keeps it in `unp->unp_addr`, but this Sony build sends every
name through the VFS bind helper at `0x80b9cc55` (`0x80802730`); the AGENT.md
bind results say no writable path is reachable. `IPV6_HOPOPTS`/`DSTOPTS`/
`RTHDR` with length 104–128 are persistent and user-filled, but require
`PRIV_NETINET_SETHDROPTS` (`0x80840970` case 0x16/0x17/0x18 privilege checks),
which the sandbox does not have. So `IP_MSFILTER` remains the practical
reclaim.

**Write primitive without an indirect call:** `task->next` (hook+0x48) is
written to the taskqueue head at `0x806f38dc`. After that write the worker
treats the new head `V` as a task and executes
`[V]`, `[V+8]=0`, then `call [V+0x10]`. Choosing `V = target-8` gives a
2-byte zero store at `target` before the (uncontrolled) call — a noisy but
real write that does not need a text address.

### 1.6 KASLR-free proof (recommended probe)

The `ta_func` call needs the runtime address of a CFI-valid task thunk (the
slide comes from the rtsock leak, AGENT §5.2), but the UAF itself can be proven
without one by reclaiming the hook with a **new −15 hook**, which the kernel
fills with valid thunk values:

1. One kqueue `K`. Arm N decoy −15 knotes with `EV_ADD|EV_ONESHOT`, ident
   1…N, `data = &ts` with `ts = {0, ~200 µs}`. The −15 filter is not fd-based
   (`f_isfd = 0`), so one kqueue can hold all N idents and this does not
   consume N fds. Arm the victim **last** (ident `V`). The wheel inserts equal
   expiries FIFO (`0x80cecd40` advances on `jbe`), so the victim is enqueued
   after the decoys.
2. Poll/wait until all fire (e.g. 1 ms). The timer thread has enqueued N
   tasks; the worker is still draining them.
3. `EV_DELETE` ident `V` on `K`. This frees the victim hook (128 bucket) and
   the victim knote (UMA) while the victim task is still in the queue.
4. Immediately `EV_ADD|EV_ONESHOT` a fresh −15 knote ident `P` on a second
   kqueue `Kp`, with a long (99 s) timer. Its `malloc(0x68)` will normally
   reuse the just-freed victim hook; its fields are all valid
   (`ta_func = 0x80472120` thunk, `ta_context = kn_P`).
5. Non-blocking `kevent(Kp)` after a few ms. If the stale queued task
   executes, it reads the **new** hook's task fields and calls
   `0x8051f980(kn_P)`, activating `P` long before its own timer. An event on
   `Kp` is the UAF proof.

Positive signal: `kevent(Kp, ..., 0 timeout)` returns an event for ident `P`
with its 99 s timer still armed. Negative: no event (reclaim missed, or the
task ran before step 3/4 — increase N and shorten the gap).

Risk: the worker's post-call `0x80e2f2a0(task)` (`0x806f39db`) runs on
`hook+0x48`; with a real new hook that is the same layout it normally sees, so
this is expected to be benign. A miss is a silent no-op, not a panic.

A second, independent oracle reclaims the **knote** instead: after step 3,
`EV_ADD` a fresh −15 knote on `Kp` (UMA knote zone, same CPU) and look for an
early event on `Kp`; the stale task's `ta_context` then points at `kn_P` while
`ta_func` still comes from the intact freed hook. This proves the UMA half of
the UAF with no text address and no hook reclaim.

### 1.7 Reachability

| Gate | Status |
|---|---|
| `kevent` (363) | works from the sandbox (probe91/93) |
| filter −15 `EV_ADD|EV_ONESHOT` | attaches (probe93; plain `EV_ADD` = `EINVAL` by the `kn+0x3a & 0x10` test) |
| `EV_DELETE` −15 | returns 0 (probe101) |
| `IP_ADD_MEMBERSHIP` + `IP_MSFILTER` | probe85 / probe103 (`join` and 128-byte `malloc`/`copyin` reached) |
| thread / timing | `thr_new` confirmed; `cpuset_getaffinity` readable (AGENT §11.4) |

### 1.8 Why probes 104–107 are not a refutation

`probe107` observed `data=1` from a non-blocking `GET` at 1 ms and concluded
"the timer fired AND the expiry task already ran". That GET can only observe
that the knote was activated — it cannot order the activation against the free.
The three ways to get `data=1` are: (a) task ran before the delete; (b) task
ran after the delete on still-intact freed memory; (c) task ran on reclaimed
memory. The probe notes do not record a free→reclaim sequence (the 128-byte
`IP_MSFILTER` chunk is transient and was not looped), and they do not record
the decoy arm order: if the victim was armed first (the natural construction),
the FIFO wheel/queue runs it first and the delete always loses. The clean
results are therefore expected even if the UAF is live; they do not distinguish
(a) from (b)/(c). The static free-with-a-queued-task is unconditional, so the
lane should be re-opened with the probe in §1.6.

---

## 2. Candidate table

| # | Object | Allocator / size | Free site | Later use | Reclaim | Reach | Verdict |
|---|---|---|---|---|---|---|---|
| 1 | Sony `EVFILT -15` hook (and its embedded task) | `malloc(0x68)` general, 128 bucket | `0x8051f940` (detach, after `0x80cece10`) | timer thread `call [hook+0x30]` `0x80ced22b`; worker `ta_func` `0x806f397a`; expiry task `[kn+0x70]` → `0x80ced060` | 128-byte `IP_MSFILTER` kss (transient, user bytes); or new −15 hook | yes | **live (timing-gated), §1** |
| 2 | Sony −15 knote (`ta_context`) | `uma_zalloc(knote_zone)` | kqueue delete path | `0x8051f980(kn)` uses `[kn+0x28/0x50/0x70]` | new knote (EV_ADD) | yes | **live (same trigger), UMA half** |
| 3 | `im6o_membership` / `imo_membership` array | `realloc`, 504…16376 B (≤ kmem_zmax) | `0x80b0f9a5` / `0x80b1e555` on partial-realloc error | next join/leave indexes the array; entries are pointer/list nodes | same-size general malloc | yes in principle | real UAF, but needs a targeted `M_NOWAIT` failure; previous no-go stands |
| 4 | `im6o_mfilters` / `imo_mfilters` array | `realloc`, 1512…49128 B | `0x80b0f9b9` / `0x80b1e569` | same | same | yes in principle | as #3 |
| 5 | `ip6_pktopts` (0xd0) + inner option buffers | `malloc(0xd0)` / `malloc(len)` | `0x80840380` (clears + NULLs), `0x8083ffc0` | GET/`ip6_output` read options | zone 256 | yes | no stale inpcb pointer: set/clear under `inp+0x180` |
| 6 | `filedescent[nfds]` (SCM_RIGHTS) | `malloc(nfds*0x30, M_FILECAPS)` | `unp_freerights` | `unp_externalize` | — | yes | patched (SA-19:17 shape; cleanup on every path) |
| 7 | control mbuf / `MT_CONTROL` | mbuf UMA | `m_freem` | `soreceive` / `unp_*` | — | yes | no general-malloc UAF; MSG_PEEK now drops SCM_RIGHTS (§3.2) |
| 8 | `unp_addr` | `malloc(0x6a or sa_len-1)` | `uipc_detach` | `unp_peeraddr`/bind checks | user bytes | bind unreachable | not a candidate today; useful only if a writable path appears |
| 9 | `struct socket` `so_peer` (netcontrol) | UMA 0x568 | `sodealloc 0x807107c0` | timer/`sorwakeup` write `0xa5` | socket zone | yes | same async shape, not general malloc; fixed byte write |
| 10 | `kqueue` struct / `kq_knlist` | `malloc(0x128)` / `malloc(n*8)` | `kqueue_close 0x8051d5c0` | scan/register | — | yes | refcount + `seldrain`/`knlist_destroy`; no stale use found |
| 11 | `EVFILT_AIO` | — | — | — | — | — | entry 2 of `sysfilt_ops` is `null_filtops` (`0x81cd92f8`, attach returns 6) |
| 12 | `sendfile` hdr/trl `uio` | `malloc(iovcnt*16+0x30)` (`0x80990020`) | `0x80a42b3c`/`0x80a42b4f` after `fo_sendfile` | — | — | yes | copied into mbufs synchronously; no retention |

---

## 3. Near-misses and explicit negatives

### 3.1 `im6o_grow` / `imo_grow` — genuine general-malloc array UAF, allocator-gated

Kept as near-miss #1. The shape is textbook: `realloc()` frees the old array on
success, and the error path frees the new array while
`imo->imo_membership` / `imo->im6o_membership` still holds the old pointer
(`0x80b0f8b0` / `0x80b1e460`). The next join/leave dereferences the dangling
array and its pointer entries. Both arrays are ordinary kmem malloc
(504…16376 B and 1512…49128 B, all below `kmem_zmax = 65536`), so they are
reclaimable in the same buckets. The blocker is unchanged from
`research/subagent_imo_grow_design.md`: the trigger needs a targeted
`M_NOWAIT` failure of exactly one of the two reallocs, and the reachable
socket-buffer sink cannot empty the VM free list. The last growth step
(2047→4095, sizes 32760 and 98280) is also out of ROP reach. Not rehashed as a
new finding; recorded here because it is the only other general-malloc UAF with
attacker-influenced pointer contents.

### 3.2 SCM_RIGHTS on `MSG_PEEK` — sanitized in 14.00 (closed)

This looked promising: 11.4 `soreceive_generic` copies the internal `MT_CONTROL`
mbuf for `MSG_PEEK` instead of externalizing it, and the internal SCM_RIGHTS
payload is an array of 8-byte `struct filedescent *` — a kernel-pointer leak.
A later FreeBSD main added `unp_peek_control()` to replace each descriptor with
−1 precisely because of this. The PS5 14.00 build already has the equivalent
behaviour inline in `soreceive_generic` (`0xffffffff80711fb0`):

```
80712400  test r13b,2            ; MSG_PEEK
80712404  jne  0x80712440        ; peek path
...                              ; non-peek: sbfree + chain, then dom_externalize
80712445  edx = [r8+0x18]        ; control->m_len
80712449  cmp edx, 0xc
80712452  cmp dword [rax+4], 0xffff   ; cmsg_level == SOL_SOCKET
8071245b  cmp dword [rax+8], 1        ; cmsg_type == SCM_RIGHTS
8071245f  je   0x807124a0        ; <-- SKIP the copy entirely
8071247d  call 0x80c28a60        ; non-rights cmsg: m_copym
```

So a peeked SCM_RIGHTS cmsg is dropped, not copied; the kernel pointers never
reach user space, and the queued cmsg is untouched. The non-peek path calls
`dom_externalize` at `0x807125bb` (through `[pr_domain+0x20]`, loaded at
`0x80712596`) and then `m_freem`s the internal mbuf at `0x80712533`; on
`recvit` copyout failure the installed fds are closed by `0x8073b000`
(`fget 0x80938720`, `fdclose 0x80939e60`, `fdrop 0x80937700`). No UAF, no leak.

### 3.3 `ip6_clearpktopts()` misses `IPV6_2292DSTOPTS` — leak, not UAF

`0x80840380` switch has no case 0x17 (23); `ip6_setpktopt` case 0x17
(`0x80840970`) therefore overwrites `opt+0x68` or `opt+0xb8` without freeing
the previous buffer. A repeated 2292-DSTOPTS set leaks 8…2048 bytes. The old
pointer is not retained anywhere, so this is heap shaping / DoS only, and the
cmsg path requires `PRIV_NETINET_SETHDROPTS` anyway.

### 3.4 `ip6_pcbopts` / `IPV6_2292PKTOPTIONS` — lock fix present

`0x8083ffc0` clears `*in6p_outputopts` **before** parsing and frees the object
on every error path; the caller `0x8083f58x` holds `inp+0x180` across the call.
No other inpcb pointer to the `0xd0` object exists. GET (`ip6_getpcbopt`) reads
under the read lock and copies from the stored, set-time-validated header. No
stale pointer found. This is the patched CVE-2020-7457 shape.

### 3.5 `netcontrol` `so_peer` / embedded callout — same async shape, not general malloc

`subagent_netcontrol_kernel_timer.md` already documents the real window:
`sodealloc` (`0x807107c0`) drains only the callout it owns; the callback
captures the peer at `0x80738ab1`, walks knotes, then writes `0xa5` to the
captured peer at `0x80738b16`. The retained object is the **socket UMA zone**,
and the only retained write is a fixed 2-byte value. It is the same
"completion outlives the free" class as §1, but it does not meet the
general-malloc / arbitrary-pointer requirement. The `cmd 0x20000024` callout
also never frees the hook because the hook is embedded in the socket.

### 3.6 `sendfile` and `aio`

* `sys_sendfile` (`0x80a429b0`) builds the hdr/trl `uio` with
  `0x80990020` (`malloc(iovcnt*16+0x30)`), passes it to `fo_sendfile`
  (`0x80a42af5`), and frees it at `0x80a42b3c/0x80a42b4f` for both success and
  error. The socket path copies the data into mbufs before returning; no
  pointer into the `uio` is retained. The async `sf_buf` path is UMA and is the
  known page-cache bug, not a general-malloc UAF.
* POSIX `aio_read`/`aio_write` enter through a `priv_check`-style gate with
  privilege `0x2ab` at `0x80da70e2`/`0x80da7122`, i.e. they are privilege-gated
  at the syscall entry, and the Sony object model was patched in 14.00 by moving
  waiter nodes to the caller stack (parent addendum;
  `research/subagent_aio_sony.md`).
  `EVFILT_AIO` is `null_filtops` (§1.1), so the `kevent` route into AIO is
  stubbed. No network/control heap node equivalent to the 13.60 waiter was
  found. (`aio_multi_*` remains outside this audit.)

### 3.7 `kqueue` core

* `ident` is clamped to `<= 0x7fffffff` before `kqueue_expand`
  (`0x8051a9e0`), so the `int newsize` rounding in `0x8051fa00` cannot wrap.
* `knote` is UMA, not general malloc (`0x8051a992 call uma_zalloc`), and the
  `0x128` kqueue object is refcounted; `kqueue_close` (`0x8051d5c0`) does
  `seldrain` and `knlist_destroy` and waits for `kq_refcnt`.
* The only general-malloc object with an asynchronous reference is the −15 hook.

### 3.8 `sofree`/`sodealloc` drain

`0x807107c0` explicitly does, in order: `callout_stop` on the peer's callout
(`0x807108d6`), peer back-pointer clear (`0x807108ea`), own `callout_drain`
(`0x80710920`), a Sony global-queue flush that unlinks mbufs whose
`[mbuf+0x60]` equals the dying socket (`0x80559500`, compare at `0x805595ec`),
`dom_dispose` of the receive queue (`0x8071095e`), `sbrelease` of both buffers
(`0x807109ab`/`0x807109b6`), `seldrain` (`0x807109be`/`0x807109c6`),
`knlist_destroy` (`0x8051c6d0`), then `so_dtor` (`0x80710020`). Nothing here
frees a general-malloc node that a completion holds; the Sony queue elements
are mbufs.

---

## 4. Closed families (summary)

| Family | Why closed |
|---|---|
| `unp_internalize` empty SCM_RIGHTS NULL write | known dead end (page 0 unmapped; only a panic) |
| CVE-2019-5607 f_count leak | cleanup + `unp_freerights` present on every path; stronger `cmsg_len >= 16` check |
| `MSG_PEEK` SCM_RIGHTS kernel-pointer leak | 14.00 skips SCM_RIGHTS cmsgs on peek (`0x8071245f`) |
| `IPV6_MSFILTER` lock-drop UAF | copyin/malloc before lookup, no unlock (confirmed fix) |
| `ip6_pcbopts` / `IPV6_2292PKTOPTIONS` UAF | set/clear under `inp+0x180`; pointer NULLed before parse |
| `ip6_clearpktopts` 2292DSTOPTS | leak only; privileged path |
| `IP_MSFILTER` 128-byte kss as a victim | transient: freed inside the same `setsockopt`; only useful as reclaim |
| `im6o_grow`/`imo_grow` | real UAF, allocator-failure-gated; no-go stands |
| `icmp6filt` NULL write | raw socket only; filter allocated at attach |
| `SO_ACCEPTFILTER` | dead code (always `ENOENT`) |
| `kqueue` ident/size overflow | `ident <= 0x7fffffff` clamp present |
| `kqueueex` `cr_ref` leak | `crfree` on the `copyinstr` error path |
| `EVFILT_AIO` | maps to `null_filtops` (entry 2, `0x81cd92f8`) |
| `sendfile` uio retention | freed after `fo_sendfile`; data copied synchronously |
| POSIX AIO / pipe AIO | `priv_check(0x2ab)` at entry; 14.00 waiter-node fix |
| `netcontrol` peer/timer | socket UMA zone, fixed `0xa5` write; same shape but not general malloc |
| `soshutdown`/`soabort` free path | drains callout/knlist; Sony queue holds mbufs only |

---

## 5. Recommended probes (in order)

1. **KASLR-free UAF proof (safe).** §1.6: N decoy −15 timers first, victim
   last, delete after fire, re-arm one long −15 timer, watch for an early event
   on the new kqueue. Positive signal is an event on a 99 s timer.
   Suggested shape: `N = 400–800` knotes on one kqueue, decoy `ts =
   {0, 0x68db8bac710cb * 2}` (~200 µs), victim same, then `kevent` delete
   ident `V`, then `kevent` add ident `P` on `Kp` with a long `ts`.
2. **Controlled-call proof (needs the rtsock slide).** Same as (1) but after
   the delete loop `setsockopt(IP_MSFILTER, nsrcs=1)` with the §1.5 payload,
   `ta_func` set to a **CFI-valid task thunk** (e.g. the −15 task thunk
   `0x80472120`, which is `0x8051f980`) and `ta_context` a live knote, to avoid
   a panic. An arbitrary text address will fail the check at `0x806f395e`.
3. **Knote half.** After the delete, `EV_ADD` a fresh −15 knote and look for
   its early event; proves `ta_context` dangling without hook reclaim.
4. Do **not** use `EV_DELETE` timing of 1 ms as the race window; the window is
   the decoy backlog, not the timer period.

If (1) fires, the general-malloc `ta_func` call in (2) turns the finding into
an arbitrary call; with the rtsock leak it is a kernel-code-execution
candidate. If (1) is silent with N = 800 and a tight delete, the lane can
finally be closed as "task always runs before the detach is observable".

---

## 6. Caveats

* [C] = read from the disassembly; [H] = inference.
* The `free(hook)` is unconditional [C]; the only unknown is whether a task can
  still be queued at that instant [H, but strongly supported by the decoy-order
  argument and the absence of any taskqueue cancel].
* `0x68db8bac710cb = 2^64/10000` is read as a fixed-point 1/10000 s clamp [C
  for the constant; H for the unit, inferred from the `0x80cf49c0` time source
  and the `schedule` addition].
* The claim that a new `malloc(0x68)` reuses the just-freed hook is a LIFO
  per-CPU UMA-cache argument [H]; a miss is silent, so the probe is safe to
  repeat.
* `0x80e2f2a0(task)` after the callback is not fully identified; if it is not
  task-free-like, the hook-reclaim probe could take a different (still
  kernel-space) path. The knote oracle (§1.6 second half) is the safer of the
  two.
* Nothing in this note was tested on hardware; all probe results quoted are
  from the existing notes.
