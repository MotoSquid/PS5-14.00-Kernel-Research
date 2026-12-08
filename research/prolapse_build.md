# Prolapse build state — PS5 14.00 AIO `aio_multi_delete` ABA

**Status:** active build, 2026-11-30. Local-only; nothing committed or published.
This file is the resume point if the conversation is compacted. Read it first,
then `research/subagent_uaf_vm_aio.md` §2 and `dump/prolapse/prolapse.c`.

---

## 1. Why this is the bug

The user has video of a 14.00 console: Guide/Tips WebKit exploit → host message
“Serving ELF loader on <ip>:9021” → “Spawning elfldr.elf…” → “Bootstrapping
elfldr.elf…” → debug settings. Those strings are `ps5-payload-dev/elfldr`
`bootstrap.c`; the chain needs a kernel exploit that already gives the port-9020
ELF loader. So the video is a full 14.00 kernel chain.

Firmware mapping:

| build | image | notes |
|---|---|---|
| 14.00 | `dump/kernel_1400/kernel_1400.elf` (Sep 9, `J03984597`) | target |
| 14.10 | not in repo (Oct 1) | still vulnerable per public reporting |
| 14.20 | `dump/kernel.elf` (Oct 27, `J04018345`) | **fix build** |

`aio_multi_delete` (662) in 14.00 drops the shared `sx`, then re-acquires the
entry exclusively and **never compares the object to the one validated in
phase 1**. 14.20 adds:

```
0x805b8bfc  mov r14, [rax]          ; capture identity token *obj
0x805b8c14  call 0x805a2e90         ; exclusive re-lookup
0x805b8c26  cmp [rax], r14
0x805b8c29  jne 0x805b8d51          ; abort, no free
```

14.00 has none of that. Public reporting dates the Prolapse fix to **14.20**;
the public status report lists Prolapse as a 14.00/14.10 bug. This is the
matching 14.00 defect.

**The obvious same-id double delete is a no-op** (phase 2 sees
`queue_ent[idx] == NULL` and skips the whole free block). The live trigger is
the **ABA** described below.

---

## 2. Object / id model (14.00)

| item | size | malloc zone | note |
|---|---:|---:|---|
| AIO object | 0x30 | 64 | type tag `0x81cf5f40` |
| request header (`reqhdr`) | 0x58 | 128 | `0x81cf5e60` |
| queue entry (`qe`) | 0x58 | 128 | `0x81cf5df0` — **the UAF object** |
| descriptor copy | n*0x28 | 64 | `0x81cf5d80` |
| queue pointer array | n*8 | 16/32 | `0x81cf5f40` |

Id table `proc+0xc48`, entry stride 0x30:
`+0x00` sx pointer, `+0x10` object, `+0x18` owner token, `+0x20` type,
`+0x22` busy, `+0x24` next-free/gen spill, `+0x26` state (1 free, 3 live),
`+0x28` 16-bit generation.

`id_free` `0x805a2570` increments generation. `id_alloc` `0x805a2020` reuses the
LIFO free list and preserves generation. Handle =
`(gen & 7) << 13 | slot13` (`0x805a2620` compares it). **Eight frees of the
same slot wrap the handle.** A single-mode `aio_submit_cmd` object has
`count = 1`, `live = 1` even when it carries `n` sub-requests; its queue
entries stay linked in the engine TAILQ.

---

## 3. The primitive

`free_queue_entry` `0x805bc7c0`:

```
notify = *(qe + 0x40);
if (notify) {
    if (atomic_fetchadd_32(notify + 0x28, -1) == 1)
        free(notify);            /* arbitrary-free */
    *(qe + 0x40) = 0;
}
free(qe);                        /* zone 128 */
```

So a reclaimed `qe` with controlled `+0x40` gives:
* arbitrary 32-bit decrement at `(ptr + 0x28)`, and
* when the decrement yields 1→0, `free(ptr)` at an attacker-chosen address.

The aiod (`0x805bd3b0`) later walks the same entry if it is still linked:

| qe offset | aiod use | address |
|---|---|---|
| `+0x40` | `struct file *`: `lock xadd [file+0x28],-1`, `fdrop` at 1 | `0x805be219..0x805be233` |
| `+0x10` | descriptor/copyout pointer | `0x805be032..0x805be0ea` |
| `+0x20` | reqhdr: lock `+0x20`, dec `+4`, set `+8`, walk `+0x50` | `0x805be1da..0x805be2b1` |

**Reclaim:** `qe` is `malloc(0x58)` → 128-byte zone. User-controlled 128-byte
allocations exist: `setsockopt(IPPROTO_IPV6, IPV6_DSTOPTS/HOPOPTS/RTHDR,
optlen≈120)` copies the user buffer verbatim (the public kit uses this and
`IP_MSFILTER`; both land in the same zone). Verify on target which option the
kernel accepts (the gist probes all three).

---

## 4. Syscall ABI (verified in the public kit, 14.10; same numbers on 14.00)

`libkernel_web` stub RVAs (from `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js`):

| # | name | RVA |
|---:|---|---:|
| 662 | `aio_multi_delete` | `0x1b630` |
| 663 | `aio_multi_wait` | `0x1c480` |
| 664 | `aio_multi_poll` | `0x1b510` |
| 666 | `aio_multi_cancel` | `0x1c460` |
| 669 | `aio_submit_cmd` | `0x1d5d0` |
| 670 | `aio_init` | `0x1d4d0` |

Request struct (0x28 bytes):

```c
typedef struct {
    int64_t  offset;   // +0x00
    uint64_t nbytes;   // +0x08
    void    *buf;      // +0x10
    void    *unk;      // +0x18
    int32_t  fd;       // +0x20
    int32_t  pad;      // +0x24
} SceAioRWRequest;
```

ABI:

```c
aio_submit_cmd(cmd, req, n, prio, ids);   // cmd 1=READ, 2=WRITE, |0x1000 = multi
aio_multi_delete(ids, n, errs);           // errs: int[n]
aio_multi_poll(ids, n, states);           // states: int[n]
aio_multi_cancel(ids, n, states);
```

Single mode = `cmd & 0x1000 == 0`. `prio = 3`. `aio_init` is optional (engine is
created lazily by `aio_submit_cmd` → `0x805bbd30(1)`).

Delete phase 1 only proceeds when `remaining == 0` and `completed != 0`
(state 3/4). A pending read must be cancelled first. A completed write can be
deleted directly.

---

## 5. Trigger designs

### 5.1 Same-id double delete — NO-OP

Both threads call `aio_multi_delete` on the same id. The loser's phase 2 sees
`queue_ent[idx] == NULL` (the winner zeroed it) and skips the free. Do not
spend time on this.

### 5.2 ABA (the live path)

1. Thread A calls `aio_multi_delete(V)` where V is a completed single-mode
   object at generation G. Phase 1 validates V, drops S at `0x805b874b`.
2. Thread B frees/reuses the same id-table slot eight times
   (`delete` + `aio_submit_cmd`) while A is between S-drop and X-acquire.
   After the 8th install the handle wraps to G and the slot is live with a
   fresh **single-mode** object (count=1, live=1, pending queue entries still
   linked).
3. A's phase 2 `id_lookup_exclusive` returns the new object. 14.00 has no
   identity compare, so A frees the new object's `queue_ent[0]` (and arrays /
   object) even though the entry is still on the engine TAILQ.
4. Reclaim the freed `qe` (zone 128) with a 128-byte controlled option before
   the aiod walks it. Then the `+0x40` lever / `+0x20` reqhdr path applies.

**Hard part:** A must stay asleep across all 8 cycles. The gap is
`sx_sunlock` → `sx_xlock`; A can block on the `sx` or the idt mutex. On a
multi-core console the race is symmetric. The public kit used `SO_LINGER`
sockets to park the free path in `soclose`/`fdrop`; the ABA needs the same kind
of widening plus `sx` writer barging. Treat this as a tuning problem; the gist
marks stages 4–5 `[TUNE]`.

### 5.3 Alternative live shape — Sony `EVFILT -15`

`research/subagent_uaf_network.md`: `malloc(0x68)` “kq hrt” hook (zone 128) is
freed by detach after a wheel-only cancel (no `taskqueue_cancel`); the queued
task runs `call [task+0x10]` with `rdi=[task+0x18]` from the freed hook.
Reclaim with the same 128-byte `IP_MSFILTER`; decoy timers widen the FIFO
window. `ta_func` must be a CFI-valid thunk in `[0x804720D0,0x80472928]`
(e.g. `0x80472120`); `ta_context` and `task.next` are free-form. This is the
same shape as the 13.60 Bagagwa waiter node and may be the easier window.
Keep it as the fallback if the ABA cannot be won.

---

## 6. Build sequence

| step | probe | goal | status |
|---|---|---|---|
| ABI/lifecycle | `payload.probe134.js` | `aio_submit_cmd`/poll/delete work from WebContent; record 9 handles and confirm the 3-bit generation wrap; confirm zones later | **written this turn, needs run** |
| reclaim oracle | probe135 | after a won ABA, spray tagged 128-byte options and read back with `getsockopt` to prove two fds share one chunk (the double-free) | pending |
| lever | probe136 | set reclaimed `qe+0x40` to a fake notify pointer; confirm the decrement/arbitrary-free at a safe target | pending |
| R/W | probe137+ | KASLR leak + fake object overlap / ucred patch | pending |

Hardware protocol: one run per full power cycle, fresh browser, single page
load. Send `PIVOT_POST`, `POC_RESULT` lines, and the `POC_OUT` fields. Keep the
arena/thread footprint small (AIO probes are memory-trivial; no kqueues).

---

## 7. Key local references

* `dump/prolapse/prolapse.c` — public Prolapse kit (zecoxao gist, 26 Oct;
  local copy, not committed). Verified ABI/object model/`entry+0x40` lever;
  same-id race is the no-op; stages 4–5 are `[TUNE]`.
* `research/subagent_uaf_vm_aio.md` §2 — ABA analysis, addresses, zones,
  aiod uses.
* `research/subagent_aio_sony.md` §4.1 — earlier identity-gap analysis and the
  “same-id is a no-op” proof.
* `research/subagent_uaf_network.md` — EVFILT -15 re-open.
* `research/kernel_landscape_1400.md` §1.1 — 14.20 AIO fix summary.
* `dump/sysent_1400.csv` — syscall numbers/handlers.
* `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js` — stub RVAs.

## 8. Open questions

1. Does `aio_submit_cmd` succeed from uid-1 WebContent (engine/appid checks at
   `0x805ba9c4`/`0x805ba9d3`)? Probe134 answers this.
2. Does the 3-bit generation wrap visibly across 9 submit/delete cycles on
   14.00? Probe134 records the handles.
3. Which 128-byte option (`IPV6_DSTOPTS`, `IPV6_HOPOPTS`, `IPV6_RTHDR`,
   `IP_MSFILTER`) lands in the same zone as `m_aio_reqs2` on 14.00? Probe135.
4. Can the ABA window be won with `SO_LINGER` + `sx` barging on the 5-core
   WebContent cpuset, or do we need the EVFILT -15 fallback? Tuning.

## 9. Rules

Local-only: no commits, pushes, uploads, or publication. One exploit run per
cold boot. Panic-prone tests only on the expendable console with recovery ready.

---

## 10. Run log

### probe134 run 1 (2026-11-30, one cold boot, no OOM)

`PIVOT_POST result=0x7c00000000`, `VERDICT 124`. All 47 calls executed
(`aio_submit_cmd`, `aio_multi_cancel`, `aio_multi_delete` all returned 0).

```
sv      = fd 7, fd 8
ids     = 9f 00 00 00  a0 00 00 00  a1 ... a7   (nine increasing slots)
states  = 01 01 04 04 04 04 04 04 04             (cancel output)
errs    = 10 00 02 80  (x9)                       (0x80020010 = EBUSY)
```

Interpretation:
* **`aio_submit_cmd` is reachable from uid-1 WebContent** — the engine is
  created lazily and returns valid single-mode handles.
* The delete's per-id `0x80020010` is the **`reqhdr->completed == 0` EBUSY**
  path (`0x805b86b4/0x805b86ea`), not an ABI failure. `aio_multi_cancel` sets
  the state to 4 but does **not** publish `completed`; `aio_multi_poll` is the
  writer of `reqhdr->completed` (`0x805b9e36`). The gist calls cancel → poll →
  delete for exactly this reason.
* Because every delete failed, the id slots were never freed, so the next
  submit allocated a new slot (`0x9f..0xa7`) instead of reusing one. The handle
  generation was therefore not exercised.

**Fix (in the file now):** the flow is `submit(READ pending) → cancel → poll →
delete`, matching the public kit. The read must be pending (idle socketpair)
so cancel has something to abort; poll then sets `completed`, and delete takes
the free branch. If this works, the nine handles should keep the **same slot**
and walk `(gen&7)<<13` (e.g. `0x9f, 0x209f, 0x409f, …, 0xe09f, 0x9f`).

### probe134 run 2 (2026-11-30, one cold boot, no OOM) — SUCCESS

`PIVOT_POST result=0x7f00000000`, `VERDICT 127`. Corrected flow
`submit(READ) → cancel → poll → delete`.

```
sv    = 5,8
ids   = 9f 00 00 00 | 9f 20 00 00 | 9f 40 00 00 | 9f 60 00 00 | 9f 80 00 00 |
       9f a0 00 00 | a0 00 00 00 | a0 20 00 00 | a0 40 00 00
errs  = 0 0 0 0 0 | 10 00 02 80 | 0 0 0
cstates = 4 4 4 4 4 1 4 4 4
states  = 4 4 4 4 4 2 4 4 4
```

- **Slot reuse and the 3-bit generation are confirmed**: cycles 0–5 kept slot
  `0x9f` with handles `0x9f, 0x209f, 0x409f, 0x609f, 0x809f, 0xa09f`
  (gen 0..5). Cycle 5 hit a transient `EBUSY` because the aiod was still in
  state 2 when poll ran (cancel had returned state 1); the slot stayed live and
  cycle 6 allocated `0xa0`, which then wrapped `0xa0 → 0x20a0 → 0x40a0`.
- This is exactly the ABA foundation: eight successful frees of one slot wrap
  `gen & 7` back to the original handle.

## 11. ABA feasibility — the blocker

The ABA needs A's `sx_sunlock` → `sx_xlock` gap to contain **eight complete
free/reuse cycles by B**, i.e. the lock must grant B repeatedly before A's
single phase-2 lookup. That is `sx` writer barging/starvation, not a timing
window we can widen with sleeps. The console levers that would make it
controllable are closed:

- `cpuset_setaffinity` returns 0 but the mask never changes (probe117);
- `rtprio_thread` REALTIME/NORMAL is `EINVAL` from WebContent (probe119);
- no `fork`, no per-thread CPU pinning, no priority borrowing.

Combined with the public retraction (“the freed AIO object cannot be made to
corrupt memory on PS5”, 2026-11-04), the ABA is **not a practical WebContent
primitive on this console** with our current control set. Probe134 proved the
object/id behaviour is real; it does not make the lock race winnable.

**Recommendation:** stop spending boots on the ABA and build the kernel-context
alternative — Sony `EVFILT -15` (see `research/subagent_uaf_network.md`). It has
the Bagagwa shape but the “window” is a taskqueue delay we can widen
deterministically with decoy tasks, and it needs no CPU affinity or priority.
The open problem there is the reclaim payload: `ta_func` must be a CFI-valid
thunk and `ta_context` needs a kernel pointer, so a KASLR/heap leak is a
prerequisite. The rtsock leak gives KASLR; the heap pointer still needs a
source.

## 12. Five-pass synthesis (2026-11-30)

| pass | result | relevance |
|---|---|---|
| `subagent_uaf_scan.md` | no WebContent-reachable general-malloc same-function UAF; one `if_clone` double-free in driver registration | negative |
| `subagent_uaf_sony_tables.md` | no general-malloc UAF in the Sony tables; AIO ABA race-gated; `ktimer` destructor unresolved (dedicated 0x120 zone) | negative |
| `subagent_uaf_network.md` | **EVFILT -15 hook UAF live**: `malloc(0x68)` (zone 128), detach cancels wheel only, queued task calls `[task+0x10]` with `rdi=[task+0x18]`; reclaim 128-byte `IP_MSFILTER`; decoy timers widen the FIFO window | **best live** |
| `subagent_uaf_vm_aio.md` | AIO delete ABA live statically, but needs `sx` barging across 8 cycles | race-gated |
| `subagent_uaf_field_frees.md` | only function-pointer stale field is `peer->so_upcall` (+0x190) at `0x80b2d6ac/0x80b2d6e1`; socket zone is M_ZERO and the accept-filter writer is stubbed, so normally NULL. No reclaimable stale field elsewhere | socket UAFs stay weak |

### Consequence

The practical ranking is now:

1. **EVFILT -15 taskqueue hook UAF** — kernel-context window, no CPU
   affinity/priority needed, 128-byte user-controlled reclaim. Blocker: a
   kernel pointer for `ta_context`/`ta_func`. `ta_func` must be a CFI-valid
   thunk in `[0x804720D0,0x80472928]`; `ta_context` needs a live/fake kernel
   object. KASLR can come from the rtsock leak; a **heap pointer** is the
   missing prerequisite.
2. AIO ABA — object/id behaviour confirmed (probe134), but the lock race is not
   controllable with the gated affinity/priority set; public retraction agrees.
3. Socket `so_peer` UAFs — wide windows, but the only function pointer
   (`so_upcall`) is normally NULL and the socket zone is M_ZERO.

Next build step (if EVFILT -15 is chosen): resolve a kernel heap pointer. The
rtsock leak gives kernel text/data; check whether any captured rtsock pointer is
a heap object we can use as `ta_context`, or find a second leak (AIO debug is
patched). Only then is the reclaim payload meaningful.

### 14.20 fix found for the EVFILT -15 lane (2026-11-30)

The Sony `EVFILT -15` (`"kq hrt"`) detach was **changed in 14.20**, which is
direct evidence that the free-with-queued-task shape was a real 14.00 defect.

14.00 `0x8051f8c0` (detach):

```
lock(kq+0x18)
call sony_timer_cancel            ; 0x80cece10
test eax,eax
je   .skip_log
log("kq hrt", ...)
.skip_log:
or   byte [kn+0x50], 8            ; KN_DETACHED
unlock(kq+0x18)
jmp  free                         ; 0x80e31770  -> free(hook)
```

14.20 `0x8051fca0` (same filterops slot, string xref at `0x8051fcd0`):

```
lock(kq+0x18)
call sony_timer_cancel            ; 0x80cef3a0 (same semantics: -1 iff bit3 was set)
test eax,eax
je   .done
.retry:
  log("kq hrt", ...)              ; edx=0x2bc
  call sony_timer_cancel
  test eax,eax
  jne  .retry                     ; spin while the timer reports in-flight/fired
.done:
or   byte [kn+0x50], 8
unlock(kq+0x18)
jmp  free                         ; 0x80e34e80 -> free(hook)
```

* Both cancels set hook bit 4 (`0x10`); `sony_timer_cancel` returns -1 iff hook
  bit 3 (`0x8`, "fired") was set on entry. The expiry task's `0x80ced060` /
  `0x80cef5f0` stage clears bits 3+4 (`and eax,~0x18`), so the 14.20 retry
  loop is a wait for the in-flight expiry state to clear.
* The 14.20 attach (`0x8051fc00` region) and timer thread (`0x80cef6e0`,
  one-shot path `0x80cef8a0`) are otherwise identical to 14.00, including the
  task thunks `0x80472120`-equivalent and `ta_context = knote`.
* Consequence: the hook is freed in 14.00 with either the callout already
  enqueued (`hook+0x48` task) or still mid-callout; the task later reads
  `ta_func`/`ta_context` from freed memory. 14.00 is the vulnerable build.

This is the pattern the lane was looking for: Sony's own diff says "do not free
the 0x68 hook until the expiry state has drained". No CVE/public note needed.

### Timing model (grounded in the disassembly)

* `sony_timer_schedule` insertion is an O(n) sorted-list walk **unless** the new
  deadline is earlier than the head (then it is O(1)).
* Attach clamps `tv_sec==0 && frac < 2^64/10000` up to ~100 us. A **negative
  tv_sec** passes the signed `cmp rcx,0x63` check, skips the clamp, and yields a
  deadline in the past -> the timer thread sees it expired immediately.
* The expiry task (`0x8051f980`) first does `mtx_lock(kn_kq+0x18)`, so the
  detach's free and the task are serialised by the **kqueue mutex**. If the
  detach acquires it first, the task provably runs after the free.
* Therefore the only requirement is: issue `EV_DELETE` after the callout fired
  but before the task acquires the kqueue lock. A deep taskqueue backlog ahead
  of the victim is the widening lever.

---

## 13. probe135 — EVFILT -15 UAF proof (built 2026-11-30)

Selected in `document/en/ps5/index.html`; file
`document/en/ps5/src/poc/payload.probe135.js`. ROP plan: 29 calls, 725/768
words, stage heap 0x14588 (47 KiB spare).

### Shape

| part | detail |
|---|---|
| `Kd` | 384 decoy `EVFILT -15` knotes, ident `0x1000+i`, `EV_ADD|EV_ONESHOT`, `data = ts{sec=-1, frac=0}` |
| `K`  | 6 victim `-15` knotes, ident `0x3000+j`, same past deadline, armed **after** all decoys |
| ticklers | 2 `thr_new` helper threads, ROP loop = blocking `kevent(Kd, NULL,0, ev,1, NULL)` |
| sweep | 6 attempts: getpid sled `[24,72,110,150,110,50]`, then one kevent call = `{EV_DELETE victim j; EV_ADD 99 s -15 ident 0x4000+j}` |
| oracle | 20 ms nanosleep, then non-blocking `kevent(K, NULL,0, evbuf,8, &{0,0})` |

Why each piece:

* **Past deadline** (`tv_sec = -1`): passes the signed `cmp tv_sec,0x63`
  check, skips the 100 us clamp, inserts O(1) at the wheel head, and the timer
  thread treats it as already expired.  The whole decoy burst is enqueued
  during the arm syscall; the victims are enqueued last.
* **Victims last**: the taskqueue is FIFO (all `ta_priority = 0`), so every
  victim task sits behind every decoy task still pending.
* **Blocking GET ticklers**: each decoy task ends in `knote_activate()`, which
  wakes both sleepers; a woken thread then takes `Kd`'s mutex, scans, copies
  out, drops the one-shot knote and re-blocks.  That makes the worker pay two
  wakeups plus a competing GET per decoy, so the drain (w) is slower than the
  enqueue (a) and a backlog builds ahead of the victims.  Dropping a decoy
  knote there is safe: a knote only becomes active after its own task has
  finished with the hook.
* **Sweep**: the victim's task can only start after it has taken `K`'s mutex,
  and our `EV_DELETE` takes the same mutex.  If the delete wins, the free is
  already done when the task runs; the task then reads `ta_func`/`ta_context`
  from the reclaimed hook.  The sleds place the six deletes at roughly
  30/120/250/450/600/700+ us after the arm.
* **Reclaim in the same syscall**: `EV_ADD` of the next change in the same
  `kevent` call mallocs the fresh `0x68` hook right after the delete freed it
  (same thread/CPU -> LIFO), so `ta_context` is a live 99 s knote.  If the
  stale task then runs it calls `0x8051f980(kn_P)`, which increments
  `kn_data` and activates `kn_P` long before 99 s.

### Expected

* `dec` and `vic` return 0.
* `tv0/tv1/tv2` (gettimeofday timevals) give the arm duration and the sled
  rate: `arm = tv0 - tv_before` is not captured, but `tv1 - tv0` covers the
  whole sweep (556 getpid calls), so `us_per_getpid = (tv1-tv0)/556`.
* `get` returns 1..N and the first event ident is `0x4000+k` -> **UAF proof**
  (the 99 s reclaimer fired early).
* `get = 0` -> the backlog never formed or the delete always won/lost the
  wrong side; tune `P135_NDEC`, `P135_NTICK`, or the sleds.

### Risk

* If the delete wins but the worker reaches the victim before the reclaimer's
  `malloc(0x68)` (i.e. between the two changes of one `kevent`), the task uses
  the freed hook.  That gap is inside one syscall (~1 us) and only matters
  when the backlog is nearly exhausted; the first sweep attempt (30 us with a
  hundreds-deep backlog) is the safest and is expected to win if the
  mechanism works at all.
* The GET ticklers free decoy hooks *after* their tasks activate the knote.
  The worker's post-call `0x80e2f2a0(task)` runs immediately after the
  callback, well before a woken GET can scan + copyout + drop, so this is not
  expected to fire; it is the second reason to prefer the earliest sweep
  attempt.

### Run protocol

Full power-cycle, fresh browser, one page load. Send `PIVOT_POST`, the
`dec/vic/get` result lines, `POC_OUT ev`, and `POC_OUT tv0/tv1/tv2`.

### probe135 run 1 (2026-11-30, one cold boot, no panic) — oracle 0

```
kqd=5 kq=8 thr0=0 thr1=0 dec=0 vic=0 get=0 errno=0
tv0 usec 656744 | tv1 usec 657259 | tv2 usec 707309
```

Sweep 516 getpids in 515 us (~1.0 us/unit): deletes at ~20/80/170/290/380/420 us
after the victim arm. `get = 0`. The chain is sound, so the miss is in one of:

1. **no backlog** — the worker kept up with the timer thread, so every victim
   task ran before the first delete;
2. **reclaim/oracle miss** — the delete won but the fresh hook/knote was not
   the one the stale task read;
3. **oracle too early** — the backlog drained in >50 ms.

`payload.probe136.js` (selected) is the safe calibration that separates these:
same 384 past-deadline decoys, no ticklers, no delete; non-blocking
GET(nevents=384) at tB, tC, +5 ms, +55 ms, +255 ms returns the count of
completed decoy tasks (the GET only drops knotes whose own task has already
finished). Interpretations are in the probe header.

### Correction to the delete/task ordering (from the 14.00 detach body)

The detach does **not** free under the kqueue mutex:

```
lock(kq+0x18); sony_timer_cancel(hook); [log]; or [kn+0x50],8;
unlock(kq+0x18)                 ; 0x8051f929
mov rdi, hook
jmp free                        ; 0x8051f940
```

So a task already waiting on the mutex can take it in the few instructions
between the unlock and `free(hook)` and finish on the live hook (benign miss).
The UAF therefore needs the victim task to be **not yet at the mutex** when the
delete runs - i.e. a real taskqueue backlog - and then the reclaimer add (next
change in the same `kevent`) must land before the worker reaches it. Both
conditions point at the backlog measurement in probe136 as the deciding
number.

### probe136 run 1 (2026-11-30) — timers fire, no backlog

```
arm 1037 us / 384 = 2.70 us/attach
n1 = 358 (at arm end), n2 = 26 (during the 355 us GET), n3 = n4 = n5 = 0
```

All 384 past-deadline timers fired and their tasks ran; `tv_sec = -1` works.
But the **producer rate is 2.70 us/attach and the worker keeps up** (358/384
done by the arm's end). probe135's victims were therefore enqueued into an
empty queue and ran before the first delete. The next lever must make the
enqueue rate exceed the drain rate:

* more blocking-GET ticklers (raise w), and/or
* a compressed expiry burst (all deadlines near the same absolute time, so the
  producer is the timer thread's `taskqueue_enqueue` loop, not the attach
  loop), which needs the per-attach slope `a ~= 2.3-2.7 us` to be compensated
  in `ts_i`.

probe137 measures the first: six ticklers plus a per-tickler stamp of the last
consumed event. `max(stamp) - tvB` is the drain tail under tickler load.

### probe137 — design (selected)

Same 384 past-deadline decoys, but **six** blocking-GET ticklers spawned
before the arm.  Each tickler does `kevent(Kd, NULL,0, ev,1, NULL)` and then
`gettimeofday(&stamp_k, 0)`.  Once every decoy is consumed the six threads
block forever, so `max(stamp_k)` is the time the last decoy task completed.

Read:

| value | meaning |
|---|---|
| `max(stamp) - tvB` ~ 0-1 ms | six ticklers still do not outrun the 2.7 us producer; next lever = compressed expiry burst or several attacher threads |
| `max(stamp) - tvB` > ~2 ms | a backlog exists under 6 ticklers; rerun probe135 with `P135_NTICK = 6` and a longer oracle sleep |
| `rest` = 0 | the ticklers consumed every event (alive and covering) |
| `rest` >> 0 | ticklers died/starved; the stamps are then not drain data |

### probe137 run 1 — w > 6.12 us under 6 ticklers

```
arm = 2352 us / 384 = 6.12 us/attach (ticklers contend with the attach)
stamps: last consumption ~300 us after the arm end
rest = 0
```

The ticklers slowed the attach from 2.70 to 6.12 us, and still the worker fell
behind by ~300 us of work (~40 tasks at w~7 us). That gives the missing
quantity: with ticklers up, **w is at least 6.12 us**, above the fast 2.70 us
producer.  The remaining problem is ordering: the ticklers must be running
while the fast producer runs, but they share the decoy kqueue mutex with the
attach.  probe138 splits the phases (arm future-deadline burst with no
ticklers -> arm victims -> spawn ticklers -> sleep -> sweep), so the burst is
produced at 2.70 us while the drain runs at >6 us, and the queue grows.

### probe138 — phase-separated attempt (selected)

Constants: 768 decoys with a shared `ts = +10 ms`, 6 victims with
`ts = +10.2 ms`, 8 ticklers spawned after both arms, `sleep 10.1 ms`, sweep
sleds `[20,40,60,60,40,20]`, then a 100 ms oracle sleep.

Timeline (all anchored to the decoy-arm end, so the arm-duration uncertainty
cancels):

| event | time |
|---|---|
| decoy arm | 0 .. ~2.7 ms (future-deadline tail inserts; producer 2.7 us) |
| victims armed | ~2.7 ms, deadline ~12.9 ms |
| ticklers spawned + blocked | ~2.7 .. 4 ms |
| decoy expiry stream | 10.0 .. 12.66 ms (deadline_i = attach_i + 10 ms) |
| victim callout | ~12.9 ms (last in the wheel) |
| wake (sleep 10.1 ms + spawn) | ~13.0-13.4 ms |
| sweep deletes | ~13.0 .. 13.6 ms |
| stale victim task runs | ~13 + pending*w (2-4 ms later if w ~ 7 us) |

The queue grows during the 2.66 ms stream because the producer (2.7 us) is
faster than the drain under 8 ticklers (>6.12 us).  The victim is behind the
whole stream and the delete fires ~0.1-0.5 ms after its callout, well before
the worker reaches it.  Reclaim and oracle are the same as probe135.

### probe139 — past-deadline attempt with 8 ticklers (selected)

probe135's exact structure, with:

* `P135_NDEC = 768` (queue growth persists over a ~4.7 ms arm),
* `P135_NTICK = 8` (drain cost clearly above the ~6.12 us attach spacing),
* sweep sleds `[20,50,80,100,90,60]` (deletes at ~20-400 us after the arm),
* the existing 50 ms sleep + oracle GET.

Why this and not probe138's future-deadline split: probe137 showed that six
ticklers already leave a ~300 us tail, i.e. the past-deadline producer
(6.12 us with ticklers up) is faster than the drain. Eight ticklers and 768
decoys should leave ~100+ tasks pending at the arm end, so the victims (armed
after every decoy) are queued for ~0.7 ms, and every sweep attempt lands inside
the window. The future-deadline variant additionally depends on the timer
thread's sub-10 us wait granularity, which is unmeasured and risky.

### probe139 run 1 — ticklers share the producer lock

```
get=0, sweep 453 us, 768 decoys, 8 ticklers
```

No oracle event. With ticklers up, the attach rate and the drain both degrade
(it is the same kqueue mutex), so the queue never grows. The ~300 us probe137
tail is the ticklers' consumption lag. Conclusion: a producer that shares the
decoy kqueue mutex can never outrun a drain that the same ticklers slow.

**Revised probe138** (selected) is the only remaining ordering in which the
producer and the ticklers are decoupled:

1. arm 768 decoys with ts = +10 ms (attach only, no ticklers) - producer free,
2. spawn 8 GET ticklers (they only touch the drain from now on),
3. arm 6 victims with ts = +8.5 ms (anchored to this instant),
4. sleep 8.6 ms (anchored to the same instant -> wake ~0.1 ms after the
   victim callouts, while the decoy stream 10.0-12.7 ms is in flight),
5. sweep `[10,30,50,60,50,30]` sleds, 100 ms sleep, oracle.

The producer during the burst is the timer thread's `taskqueue_enqueue` loop
(no kqueue mutex, no malloc/copyin/knote alloc), which is the only producer
that can be faster than the tickler-slowed drain.

### probe138 run 1 — still no oracle; now measure the victim delay directly

```
get=0, all arms and 8 ticklers fine, ev all zero, no panic
```

The timer-thread-produced burst ran but did not fire. Three explanations
remain: no backlog, wrong wake timing, or a reclaim/oracle miss.

**probe141 (selected)** isolates the first two. Same arms, but at the wake it
does three *blocking* GETs on the victims' kqueue with a 100 ms timeout and
timestamps each return:

* `tC1 - tB` ~ 0 (immediate return): the first victim task had already run by
  the wake, i.e. the delete at that instant loses.
* `tC1 - tB` > ~100 us: the task runs after the delete instant, so probe138's
  delete *should* have won and the miss is in the reclaim or oracle half.
* `tC2 - tC1` / `tC3 - tC2` give the per-task drain spacing (w) under the
  tickler load.

No delete, no free, no reclaim in probe141.

### probe141 run 1 — the delay is real; the delete must follow the callout

The blocking GET returned at tvB+991 us with the victim's event, so at the
wake the victim task was still queued. The delete at that instant would have
freed the hook in time. The failure of probe138 was upstream: the victim
deadline (+8.5 ms) sat *inside* the decoy wheel stream (stream spans the arm
duration, ending at arm_end+10 ms), so the timer thread reached the victim
entry only after hundreds of decoy entries (~2 ms lag). The delete then
cancelled an armed timer.

Revised probe138: `ts_vic = +9.7 ms` puts the victim deadline at the end of
the stream (prompt callout, no wheel lag), `sleep1 = 9.8 ms` wakes ~0.1 ms
after it, and tv0..tv3 + stored `sw` results expose the 8-thread spawn time
and every delete return. Residual backlog at the victim callout is then
`768 - arm*(1/2.7 - 1/w)*1000` minus the spawn-gap drain.

### probe138 rev2 — spawn 0.27 ms, deadline at stream end, still no oracle

All six delete+reclaim kevents returned 0; `get=0`. With `ts_vic=9.7 ms` and
the spawn at 0.27 ms the victim deadline lands at tv0+9.997 ms, exactly the
last decoy deadline, and the deletes ran 0.22-0.7 ms later. probe142 measures
the victim completion under exactly these constants (blocking GET + tv0..tvB).

### probe142 run 1 — the worker always keeps up with the deadline stream

First victim task completed 4 us after the wake. The timer thread enqueues at
the deadline spacing (one per 2.7 us attach) and the worker drains faster, so
no backlog ever forms with a spread stream, regardless of tickler count.

**Consequence:** the deadlines must be compressed. probe143 measures
`ts_i = C - 3.46 us*i` (per-entry compensated deadlines) with a sentinel
armed just after the burst and a blocking GET. If `tvE - tvD` is ms-scale the
compressed burst outruns the worker and the delete window finally exists.

### probe143 run 1 — slope correction

`ts_i = 3000 - 3.46i` made the deadlines decrease (the real attach is
2.39 us), giving O(1) inserts and an 1836 us arm, and the sentinel fired
before the burst. Run 2 uses the measured slope (2.39 us), sentinel ts=1.8 ms,
armed before the ticklers. If `tvE - tvD` stays ~1.75 ms the compression did
not outrun the worker; a ms-scale excess means the backlog exists.

### probe143 run 2 — compression confirmed (0.9 ms backlog)

`ts_i = 3000 - 2.39i` -> arm 1.09 ms, deadline window ~0.75 ms, sentinel task
0.89 ms after its deadline. The burst finally outruns the worker.

**probe144** = the attempt with that schedule: victims at +2.0 ms (just after
the burst), 8 ticklers, sleep 1.8 ms (wake ~0.12 ms after the callout), sweep
[10,20,30,40,30,20], 100 ms sleep, oracle. Window estimate ~0.3-1.5 ms, deletes
at 0.12-0.4 ms after the callout.

### Timing model settled

* Wakeup-free attach (future deadlines): **0.68 us** per knote.
* Shared-ts arm: 1.42 us -> the extra 0.74 us is the O(i) tail walk.
* With `ts_i = C - 1.0*i us` every insert is a head insert (O(1)), the arm is
  ~0.52 ms, and deadlines are spaced ~0.32 us -> ~3 enqueues/us vs ~0.5/us
  drain -> a deep backlog.
* Wake: stock `EVFILT_TIMER` on a separate kqueue with `NOTE_USECONDS`
  (fflags=4); its callout activates directly, unlike the Sony -15 task, so the
  wake is independent of the taskqueue and anchored to t0.
* probe145: victims ts=14250 us (deadline t0+14.30 ms), decoys
  ts_i=14000-1.0i us, wake timer 14450 us, sweep at +0.1..0.3 ms.

### probe145 run 1 — wake proven; sweep must cover the timer-thread lag

The anchored -7 timer fired and woke the chain (`evw` data 1), but `get=0`.
Remaining hypothesis: the Sony wheel thread processes the compressed burst at
q per entry (768*q ~ 1-3 ms), so the victim callout lands after the fixed
wake and the deletes cancel armed timers. probe146 sweeps the delete time with
800 us sleeps (6 attempts, 2 reclaimers each) and records per-attempt
timestamps so the callout can be inferred from where the oracle first fires.

### probe146 run 1 — stable arm, sweep covered 4.4 ms, still 0

Head-insert arm 0.63 us/attach (0.48 ms). The victim deadline sat inside the
burst; the stepped deletes covered 14.87-19.30 ms. No oracle. probe147 now
measures the victim task completion directly (blocking GET after the wake) so
the next attempt's delete time is derived, not guessed.

### Arm bimodality (probe147)

The decoy arm is 0.63-0.68 us/attach in the head-insert mode and 2.58 us in
the tail-insert mode; a cold insert can flip 1.0 us-slope schedules to the
slow mode, which pushes the whole burst *after* the victims and makes them run
immediately. probe148 avoids the flip by using the probe143-confirmed
2.39 us slope, which is far above the head-insert cost, so the inserts stay at
the head and the burst lands where probe143 measured a 0.89 ms backlog.

### probe148 run 1 — first positive signal

`get=2`, events ident 0x3004/0x3005 with data=1 after a successful
delete+4-add kevent for 0x3004. Arm 0.81 us/attach (head mode). Need the
probe149 control to rule out "this kernel keeps active one-shot knotes in the
queue on delete".

## 14. CONFIRMED: the EVFILT -15 UAF fires on 14.00

probe148 + probe149 control:

* `EV_DELETE` of an active one-shot -15 knote does remove it (probe149 A=0).
* probe148: after a successful delete of victim `0x3004`, a GET later returned
  ident `0x3004` active with `data=1` — the queued expiry task ran after the
  delete, read `ta_context` from the freed hook, and re-activated the old
  knote via `0x8051f980`.

So the static defect (14.00 free-with-queued-task, fixed in 14.20 by the
retry loop) is now confirmed live.  What is missing for a primitive:

1. the 128-byte hook must be reclaimed with **controlled bytes** on the same
   CPU (the kevent adds missed; the "kq hrt" log can sleep/migrate);
2. the controlled `ta_func` must be CFI-valid (taskqueue callback thunk set)
   and `ta_context` must be a **kernel pointer** we do not have;
3. the freed knote is UMA memory, not user-malloc-reclaimable.

Next requirement, in order: a kernel heap pointer + same-CPU 128-byte reclaim
(persistent `IPV6_RTHDR`/`DSTOPTS` option buffer is the candidate).

## 15. probe150 — controlled-hook reclaim proof

Reclaim object: `bind()` on an AF_UNIX SOCK_DGRAM socket. `kern_bind`'s
`getsockaddr` does `malloc(namelen)+copyin` as the **first 128-byte allocation
after the delete**, so on the same thread/CPU it takes the freed hook. An
abstract `sockaddr_un` of `namelen = 106` (= `sizeof(struct sockaddr_un)`)
lands in the 128 bucket, and `unp_bind` keeps a persistent copy too.

Payload offsets the stale task reads:

| hook offset | sockaddr offset | value |
|---|---|---|
| +0x58 ta_func | +0x58 | `0xffffffffdeadbeef` |
| +0x60 ta_context | +0x60 | 0 |

The worker's CFI check is advisory (logs at `0x806f3a57`, then jumps back to
`0x806f396a`), so the call is attempted at `0xffffffffdeadbeef` -> expected
kernel page fault with RIP = that address.

Timing is probe148's confirmed configuration (decoys `3000-2.39i us`, victims
`+1800 us`, 8 ticklers, sleep 1.8 ms, six `{EV_DELETE; bind}` attempts 400 us
apart, 100 ms, oracle). The bind results are stored (`bind0..bind5`) so a
rejected name (EINVAL/EADDRINUSE) is visible.

## 16. STATUS at 2026-11-30 — EVFILT -15 lane

> Superseded by §17–18 (2026-12-01): the timing obstacle below rested on a
> wrong tick-quantisation assumption.  HPET1 gives the -15 deadline sub-us
> precision, and WebContent's nanosleep is *not* 1 ms-rounded (`proc+0xc81
> == 1`), so the race is back on with probe157.

The defect and the primitive are confirmed; the exploit timing is not
reachable with the sandbox's timing primitives.

**Proved on retail 14.00**
* 14.20 adds the retry loop around the free; 14.00 frees the 0x68 hook with
  the expiry task still queued.
* probe148 + probe149 control: a deleted one-shot knote became active again
  after a successful `EV_DELETE` -> the queued task ran on the freed hook.
* Worker CFI is advisory (logs then calls) -> controlled `ta_func` = arbitrary
  kernel call, arguments `(ta_context, ta_pending)`.
* Unprivileged 128-byte controlled allocation via `getsockaddr`
  (`bind`, namelen 128, AF_INET); AF_UNIX is sandbox-blocked.

**Blocked by timing**
* Decoy arm bimodal 0.63 / 2.58 us per attach -> the compressed burst's
  position relative to a fixed victim deadline moves by ~2 ms.
* nanosleep is tick-quantised: a 1.3 ms request measured 2.06 ms; the ~0.9 ms
  backlog window is smaller than the error.
* The Sony wheel thread's callout lag adds another variable delay.
* getpid sleds give ~1 us/word; a millisecond wait needs ~1000 words of a
  768-word ROP budget.

**Conclusion:** `EVFILT -15` is a genuine 14.00 UAF with an arbitrary-call
shape, but it is not practically weaponizable from WebContent with the current
control set (no affinity, no realtime priority, no high-resolution sleep, no
kernel-side synchroniser). This is consistent with the public Prolapse
retraction and with the video chain using a different kernel stage.

Artifacts: probes 135-154, hardware_results.md log, this file §13-16.

---

## 17. HPET1 and the 1 ms sleep grid — probe156 (2026-12-01)

The wheel-timing decompile (`dump/ghidra_out/gh_wheel_speed.txt`, script
`tools/gh_wheel_timing.py`) settles the precision question the -15 lane was
blocked on.

### Static facts

| address | what it is |
|---|---|
| `0x80ced0b0` | `hrtimer_init`: creates mutex `hrtmtx`, gets ET **"HPET1"**, registers `0x8046e4a0` (→ `0x80ced150`) |
| `0x80e674b0` | CFI-checked `et_start(et, first, end)` wrapper (clamps to et min/max period) |
| `0x80e710a0` | HPET start: `sbt * frequency >> 32` → hardware ticks, programs comparator |
| `0x80ced150` | HPET callback: pops expired timers under `hrtmtx`, **unlocks**, calls `timer->fn(timer, arg)` |
| `0x8051f960` | -15 timer callback: `taskqueue_enqueue(system_tq, hook+0x48)` |
| `0x8051f980` | task body: body of the queued task; `ta_context` is the knote |
| `0x8051f790` | -15 attach: `malloc(0x68)`, `+0x30=0x8046daa8` (→`0x8051f960`), `+0x38=hook`, `+0x40=state`, `+0x58=0x80472120` (→`0x8051f980`), `+0x60=knote`, then `sony_timer_schedule(hook, delta)` |

So **the -15 expiry is HPET-precise**, not callout-wheel / tick quantised.
The task node is at `hook+0x48`; `ta_func` is `hook+0x58`, `ta_context` is
`hook+0x60` (the knote).  The timer's `et_start` receives a *relative* sbt
(now + delta), which is why `sony_timer_schedule` passes the bintime delta.

### Why userland sleeps were 1 ms-coarse

`nanosleep` (`0x808c7530`) computes the absolute sbt deadline and then, when
`proc->0xc81 != 1`, does

```
deadline = ((deadline + 0x418936) / 0x418937) * 0x418937
```

`0x418937` sbt is exactly **1 ms** of sbinuptime.  `0x8051eda0` (-7 attach)
and `0x8051db50` (kqueue_scan) contain the same round-up.  The flag is set by
`_exec_self_imgact` (`0x8058f4a0`): **1 for a native ET_EXEC, 0 for SELF /
ET_DYN**.  WebContent is 0, so every user sleep lands on an absolute 1 ms
grid of the same clock HPET1 uses.

### probe156 design

`document/en/ps5/src/poc/payload.probe156.js` (selected in `index.html`).

* main: create 4 AF_INET sockets, `Kd`, `K`; spawn 6 blocking-GET ticklers on
  `Kd`; `nanosleep(1 us)` → grid point `Bm`; spawn the helper; arm 768 decoys
  with `ts_i = 4.8 ms - 3.5 us*i` (3.5 us > the 2.58 us worst attach rate, so
  every insert is an O(1) head insert; the ~2.1-2.8 us deadline interval is
  below the tickler drain w and above the hrtimer per-entry cost); 20 ms;
  oracle GET on `K`.
* helper: its own `nanosleep(1 us)` → `Bh` (the next grid after the spawn,
  i.e. `Bm + 1 ms`); arm 5 victims (`0x3000..0x3004`) all at `5.0 ms`;
  `nanosleep(4.5 ms)` → wakes on `grid(Bh + 4.5 ms) = Bh + 5 ms`; 150 us
  getpid sled; then five deletes 150 us apart.  Group 0 deletes `0x3004`
  **without** a bind (benign control: if the window was hit, its queued task
  re-activates the stale knote and the oracle returns `0x3004`).  Groups 1..4
  delete `0x3000..0x3003` and immediately `bind(fd, 128-byte AF_INET
  sockaddr)` with `ta_func=0xffffffffdeadbeef`, `ta_context=0`.

Why it should be deterministic: `Bh` is the next 1 ms grid after the arm
start, so `Dj` is 5 ms after `Bh` while the decoy burst ends ≤ 4.8 ms after
the arm start (which is itself just after the spawn).  The victim therefore
always fires **after** the whole burst, so its HPET callback is not stuck
behind the burst (probe142 measured the end-of-stream lag at ~170 us).  With
6 ticklers the drain is slower than the compressed enqueue stream, so several
hundred tasks are still ahead of the victim when the five deletes land
150–750 us after `Dj`.

Local validation: main chain 263 words (limit 768), helper chain 928 words
(fits the 0x2400 helper stack), stage heap 61,400 / 65,536 bytes.

### CFI nuance

The worker's failure path (`0x806f3964 → 0x806f3a57`) calls the logger
`0x806582d0` and then jumps back to `0x806f396a` and does `call r14`.  But
`0x806582d0` itself can `ud2` after printing
`cfi_check_fail: data %p, caller %p, callee %p` (it only returns in the
`DAT_ffffffff81b1bb0c == 4` / already-logged cases).  Either outcome is a
usable canary: a panic naming `callee=0xffffffffdeadbeef` proves the reclaimed
hook was read by the worker.

---

## 18. probe156 run and probe157 correction (2026-12-01)

probe156 ran clean (no OOM, no panic, `VERDICT 80`) but oracle `get=0` and
`ev` zero.  Its stamps settle two things:

1. **No 1 ms grid.**  The helper's `nanosleep(4.5 ms)` returned in 4.589 ms
   (not 5.0 ms), and `nanosleep(1 us)` in 125 us.  WebContent's
   `proc->0xc81` is 1 in practice, so the round-up in `0x808c7530` is
   skipped.  The previous "tick quantisation" was wake/scheduling lateness.
2. **The deletes were early.**  Victim D = th1 + 5.0 ms, but the wake was at
   th1 + 4.589 ms; the benign delete ran at D-189 us and the first deadbeef
   bind at D-21 us.  Those cancelled their timers.  The 3.5 us slope also
   produced a ~2.7 us enqueue interval, which is the natural attach spread
   probe142 showed the worker keeps up with -- so probably no backlog.

probe157 (`payload.probe157.js`, selected) changes:

* helper: arm 5 victims with delta **4.8 ms**, then `nanosleep(4.8 ms)` in the
  same thread, so the wake is ~D+100 us; 150 us sled; five deletes 150 us
  apart (0x3004 benign no-bind, 0x3000..0x3003 deadbeef bind).
* decoys: slope **2.39 us** (probe143/148), C=4.8 ms.  With the measured
  0.76 us/attach, the enqueue interval is ~1.6 us, below the tickler drain.
* no 1 us-grid sleeps; main chain is 249 words, helper 914 words, heap
  61,400/65,536.

Expected delete offsets: D+~250 us (benign), then D+~400/550/700/850 us.


---

## 19. probe157 run and probe158 calibration (2026-12-01)

probe157's delete sweep landed at D+321 us (benign) and D+473..~1000 us
(deadbeef) with the intended sleep anchor (wake D+172 us), yet the oracle
was empty and no panic fired.  No delete hit [enqueue, task-run].

The leading explanation is the HPET callback lag: 768 decoys at a 1.57 us
deadline interval and a ~2-3 us per-timer callback cost push the victim's
enqueue to D+0.3-1.1 ms, so the whole sweep can be early.  The other
possibility is that the worker keeps up (no backlog) and the task runs before
D+321 us.

probe158 (`payload.probe158.js`, selected) measures it directly: same arms,
no deletes; the helper blocks in `kevent(K, 8, 100 ms)` and stamps the return.
`th2 - D` is the victim task completion delay.  Use it to place probe159's
delete just before the measured completion (and after the enqueue), e.g.
completion-300 us with a small sweep.


---

## 20. probe158 result and the backlog problem (2026-12-01)

probe158 measured the victim completion at **D+96 us** (`getret=5`, idents
0x3000/0x3001).  With the 2.39 us slope the worker drains faster than the
~1.79 us deadline interval: only ~80 decoys were ahead of the victim, and
probe157's deletes at D+321 us were already too late.

The taskqueue backlog is therefore limited by the worker's drain rate, not
by the deadline spacing (the HPET callback caps the enqueue rate at its
per-timer cost).  To widen [enqueue, task-run] the worker must be slowed.
probe159 tries the two remaining levers in one calibration: slope 1.5 us
(interval ~0.8 us) and 12 ticklers (shrunk stacks).  `th2 - D` is the number
we need; if it is ms-scale, probe160 deletes at completion-300 us, otherwise
the -15 lane has no usable taskqueue backlog.


---

## 21. probe159 result and probe160 (2026-12-01)

probe159 (slope 1.5 us, 12 ticklers, blocking-GET calibration) measured the
victim completion at **D+867 us** (`getret=1`, ident 0x3000), versus D+96 us
for the 2.39 us / 6-tickler case.  The worker is now slower than the ~0.8 us
deadline stream, so a real taskqueue backlog exists.

probe160 (`payload.probe160.js`, selected) is the exploit:

* 690 decoys (1.5 us slope) and 12 ticklers (heap 64,280/65,536; helper
  stack 0x2000, chain 842 words);
* helper arms 5 victims at 4.8 ms, sleeps 4.8 ms (wake D+~170 us), then a
  350 us sled and five deadbeef delete+bind groups 80 us apart, so the
  deletes land at D+~520/600/680/760/840 us;
* no benign control: if a delete hits the window but the bind misses, the
  task runs the original body and re-activates its knote, so the oracle GET
  still reports that ident.


---

## 22. probe160 result and probe161 (2026-12-01)

probe160's 4.8 ms helper sleep woke **828 us late** (`th2 - D = +827.8 us`):
the wake coincided with the decoy burst, so the first delete ran at
D+1164 us, past probe159's ~867 us window.  The decoy arm was also 1.46
us/attach (near the 1.5 us slope), collapsing the deadlines to a near point
and enlarging the HPET callback lag.

probe161 (`payload.probe161.js`, selected) removes the sleep-wake jitter from
the critical path: the helper sleeps only **4.3 ms**, so it wakes ~500 us
before D while the system is still idle, then an **800 us getpid sled**
crosses the burst point exactly.  600 decoys (longer sled needs the heap),
12 ticklers, deletes at ~D+400/480/560/640/720 us.


---

## 23. probe161 result and probe162 (2026-12-01)

probe161's pre-burst wake worked (`th2-D = -166.6 us`), but the 800 us sled
put the first delete at D+666 us and the bind 83 us later.  The oracle was
empty, so the task had already run: with 600 decoys the window is ~600-680 us,
not 867.

probe162 (`payload.probe162.js`, selected): sled 550 us (first delete
D+~380 us), six deadbeef victims with 80 us steps (deletes
D+380/460/540/620/700/780, binds +~80 us), hd0 stamp removed.  This covers
the window for wake lateness 0-500 us.


---

## 24. probe162 result and probe163 (2026-12-01)

probe161/162 used the same 4.3 ms sleep but woke at D-166 us and D+307 us:
the wake lateness swings ~470 us (333 vs 807 us), because the wake lands
inside the decoy burst and competes with the HPET callback/worker/ticklers.
A fixed sled cannot cover that.

probe163 (`payload.probe163.js`, selected): 100 us first sled and **10
deadbeef victims** (0x3000..0x3009) at 80 us steps.  Deletes cover
wake+100..wake+820 = D-66..D+1200 for the observed wake band, so the
~600-680 us window is hit regardless of the sleep lateness.  Binds follow
~80 us after each delete.  Heap 63,048/65,536; helper 1095 words.


---

## 25. probe163 result and probe164 (2026-12-01)

probe163's wide sweep missed: the wake was early (D-388 us) but each
delete+bind pair costs ~300 us while the hrtimer callback holds/serializes
on hrtmtx.  No pair landed in [enqueue, task-run]; the oracle was empty.

probe164 (`payload.probe164.js`, selected): 18 ticklers (0x400 stacks) to
slow the worker and deepen the backlog, widening the post-callback window so
the ~300 us delete+bind pair can fit.  Same 10-victim 100/80 us sweep.
Heap 64,488/65,536; main chain 543 words, helper 1095.


---

## 26. probe164 result and probe165 synchroniser (2026-12-01)

probe164 (18 ticklers) made the timing worse: the helper started 568 us after
spawn, its 4.3 ms sleep woke at D+1028 us, and the decoy arm slowed to 1.88
us/attach.  Slowing the worker slows the helper's wall-clock waits too.

probe165 (`payload.probe165.js`, selected) removes wall-clock waits.  Three
synchroniser -15 timers sit inside the decoy stream on their own kqueues at
D-300/-200/-100 us.  Three helpers block in `kevent(Ks)`; the worker's own
progress wakes them, and the victim is ~340/230/115 tasks behind in the FIFO
taskqueue.  The margin is task-count x w, which scales with the load, so the
helper's wake latency and the ~300 us delete+bind pair fit for the 4.5 ms
synchroniser if w > ~1.5 us.  600 decoys, 14 ticklers, heap 61,648/65,536.


---

## 27. probe165 result and probe167 (2026-12-01)

probe165's three synchronisers all woke at D+305 us (2.2 us spread) and the
delete+bind pair took only 9.4 us, yet the oracle was empty.  With 14
ticklers the worker still matched the HPET callback rate (w <= callback
cost), so the synchroniser task ran right after its enqueue and the victim
had not been enqueued yet; the delete cancelled it.

probe167 (`payload.probe167.js`, selected) repeats the synchroniser design
with **18 ticklers** (0x400 stacks; heap 59,536/65,536).  The extra
contention pushes w above the callback cost, so the taskqueue backlog forms;
the D-300 us synchroniser then sits ~340 tasks ahead of the victim, and the
helper's 9.4 us delete+bind pair has a ~340 x w margin.


---

## 28. probe167 result and probe168 (2026-12-01)

probe167 (18 ticklers) woke at D+407 us (from D+305) with a 10 us pair, but
the callback had still not enqueued the victim.  The synchroniser condition
is Q > (1+cost)*Delta with a margin of (Delta/interval)*w; for the callback
cost ~1.5-2 us/timer the optimum is Delta ~150-200 us and w > ~1.6-1.8 us.

probe168 (`payload.probe168.js`, selected): 24 ticklers, 560 decoys, same
D-300/-200/-100 synchronisers.  Heap 65,200/65,536; main chain 688 words.


---

## 29. EVFILT -15 lane final (2026-12-01)

probe168 (24 ticklers, 560 decoys, D-300/-200/-100 synchronisers) woke at
D+803 us with a 10.6 us delete+bind pair, yet the delete still cancelled.
The three synchronisers wake within 1 us, which pins the HPET callback at
~3-4 us per timer: the victim (near the end of the 560-timer stream) is not
enqueued until ~D+1.5-2 ms.  Reaching that with a wall-clock delete needs a
~1.5 ms sled (heap-bound) plus 0.3-1 ms of sleep/scheduling jitter, and a
same-queue synchroniser cannot be after the enqueue and before the task.

The -15 UAF is genuine but not weaponizable with this sandbox's primitives.
Pivot: `blockpool_*` (probe166) — reachable stubs, no cred check, page-state
array at vm_object+0x160 bounds-checked only against the vm_map_entry.


---

## 30. Blockpool lane closed; reachable-bug audit status (2026-12-01)

probe166: blockpool_open(0) returns fd 5 from WebContent.  probe169:
mmap_dmem(fd) returns EPERM.  The mmap_dmem checks are deny-list tests on the
cred (cred+0x6f/0x82 flags and cred+0x58 type), so the dmem/blockpool mapping
is intentionally unavailable to the sandboxed WebContent cred.  Without a
mapping, blockpool_map/unmap/move have no object-type-0x0b entry to operate
on.  Lane closed.

At this point every high/medium reachable kernel bug in the audit is closed or
cred-gated: -15 (timing), free_stack (allocator), blockpool (cred), physhm
(no pager), imo_grow (allocator), netcontrol (UMA), so_upcall (NULL), and the
jitshm/rdup/dmem paths (cred).  The only confirmed primitive with a real
sandbox effect is the page-cache write (CVE-2026-127748), which needs a
privileged consumer.


---

## 31. Page-cache inventory (2026-12-01)

probe170 listed "/" from WebContent: `.`, `..`, `MgFI0jekvB` (randomized app
data dir), `system_tmp`, `dev`, `user`, `av_contents`.  The dirent layout is
u32 ino / u16 reclen / u8 type / u8 namlen / name, padded to 4.

probe171 resolves the app dir at runtime with `randomized_path(602, 0, buf,
&len)` (copies proc->path) and lists it.  Next: walk the app tree for
config/registry/asset files and identify which one a privileged service
re-reads (the page-cache target).


---

## 32. App tree walk (2026-12-01)

probe171: randomized_path(602,0,buf,&len) returns the 10-char app dir name
without a leading slash; the cwd is "/".  The app dir contains only `common`
and `common_ex`.  probe172 chdirs to the runtime name and lists both with
constant relative opens.  Next: identify config/asset files under them and
which privileged service re-reads them.


---

## 33. App tree walk cont. (2026-12-01)

probe172: chdir to the app dir is denied (EINVAL) — the sandbox pins the cwd.
probe173 builds the absolute path in the stage instead: randomized_path writes
the name, store_rax overwrites the NUL with "/common" (and "/common_" + "ex"),
then open(pbuf) resolves relative to cwd "/".  Lists common and common_ex.


---

## 34. App tree inventory (2026-12-01)

probe173: `<app>/common` contains `font2`, `lib`, `cert`, `font`; the
common_ex open landed on fd 8 (6/7 already held), so the fixed getdents(6)
missed.  probe174 lists `<app>/common_ex` with an fd brute-force.

So far the readable app tree is asset-only (fonts, certs, libs) plus the
managed shell DLLs under common_ex.  There is no registry/config DB in these
directories; the RCMgr debug-menu key is not here.  The page-cache route is
weak unless common_ex or a subdir hides a config consumed by a privileged
service; the deterministic-UAF thread (subagents) is the stronger lead.


---

## 35. Four-subagent audit result (2026-12-01)

Deterministic-UAF (two subagents): no ungated deterministic UAF in the
reachable surface.  budget_delete is cred-gated (bit 62); blockpool is
type-gated; free_stack is allocator/submap-gated; netcontrol's slot stores a
bare socket and can outlive it, but the free is protocol-driven and the
reclaim is UMA socket memory.

RTM_GET leak (subagent 3): **kernel KASLR defeated**.  reply+0x170 =
&__stack_chk_guard, reply+0x180 = route_output retaddr; slide = 0x43080000
this boot; text base 0xffffffffc3290000.  Runtime slide gadgets exist in the
WebKit module (mov rax,[rdi];ret 0x9b7e7, mov rdx,rax;ret 0x2431255,
add rax,rdx;ret 0x29645a), so the exploit can relocate kernel VAs itself.

Socket options (subagent 4): persistent IPv6 header options are freed/NULLed
and length-matched; gated by PRIV_NETINET_SETHDROPTS.  probe175 checks the
gate; if unprivileged, a persistent 128-byte reclaim object is available.

The missing piece remains a deterministic kernel control-flow/write primitive.


---

## 36. Final reachable-surface state (2026-12-01)

probe175: IPv6 persistent options EPERM; socket-option lane closed.  All four
subagents and the page-cache walk are complete.  The only major asset is the
RTM_GET KASLR leak (slide from reply+0x170, cross-check reply+0x180) plus the
runtime relocation gadgets.  Every candidate free/write path is gated
(cred/type/allocator) or timing-bound; no deterministic kernel primitive is
reachable from WebContent with the current findings.

Open directions: a new vulnerability hunt in the allowed syscall surface, or
the separate video chain (ps5-payload-dev/elfldr on 9021) for the debug menu.
