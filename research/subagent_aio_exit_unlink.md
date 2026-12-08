# AIO exit-unlink audit — is the non-0/1 `qe+0x04` a deterministic dangling-list UAF? (PS5 14.00)

**Status:** read-only static subagent pass, 2026-12-06. No hardware, no console, no
commits. Only this file was written.
**Image:** `dump/kernel_1400/kernel_1400.elf` (`J03984597`). VA→file =
`VA − 0xffffffff80200000`; text `0xffffffff80210000 @ 0x10000`. All addresses below
are 14.00 and were disassembled directly with capstone 5; Ghidra bodies from
`research/scratch/tmpopencode/decomp1400/` were used as a cross-check only.
Prior reads: `subagent_aio_fresh_lifetime.md`, `subagent_aio_completion_uaf.md`.

---

## 0. Verdict

**(a) — deterministic dangling-list UAF, but the mechanism the brief proposed is
inverted.** `qe+0x04` is **not** a batch/per-mode "index" and **not** a 0/1 list
flag; it is a **per-mode monotonic sequence number** assigned at enqueue from
`engine + mode*4 + 0x1d0`. That counter is initialised to **0**, and the first qe
enqueued in a mode therefore gets `qe+4 = 0` **while being inserted into the
`engine + mode*0x10 + 0x40` list**. The unlink helper `805bcac0` interprets
`qe+4 == 0` as "this qe is on the `engine + mode*0x10 + 0x80` list" and searches
only that list, so it can never find the first qe. Exit pass 1 returns 3 without
unlinking; pass 2 frees the qe anyway. The `+0x40` list is left with a dead
pointer, and the aiod later walks it and dereferences the freed qe.

The brief's specific `qe[1..n-1]` concern is **closed**: those qes are normally
assigned `1..n-1`, are on the same `+0x40` list the helper searches for nonzero
`qe+4`, and are unlinked correctly. The failure mode is the opposite polarity:
`qe+4 == 0` while on `+0x40`. That is guaranteed for **`qe[0]` (the first qe of
the first submission in a fresh mode)** — `n = 1` is sufficient, a batch is not
required — and `805bcd70` can copy a neighbour's sequence (including `0`) onto a
later qe, so the vulnerable set can be larger than `qe[0]` early in a mode's
life (§1).

Two corrections to the prior AIO reports:

* `engine + mode*0x10 + 0x80` is **not** an "in-flight list"; it is an
  overflow/holding list (submit inserts there only when the `+0x40` queue is at
  or over the `0x170` limit, or a zero token at/over the limit; the aiod drains
  it back into `+0x40`, assigning a new sequence). In-flight `state==2` qes are
  in `+0x40` (chunked/split path) or are detached from every list (non-chunked
  path). Nothing ever moves a qe `+0x40 → +0x80`.
* The `qe+4` collision is a *fresh-engine, one-shot* condition (see §5), not a
  per-batch condition.

Confidence: writer values, list placement, helper branch, and unconditional free
are **PROVEN at instruction level**. The only ordering requirement is that the
qe still be queued when the exit teardown runs (§5.3); the free→use afterwards
is deterministic.

---

## 1. Every writer of `qe+0x04` (Task 1)

The per-mode counter `engine + mode*4 + 0x1d0` is zeroed four times at engine
init (modes 0..3): `0x805bbeb1`, `0x805bbf19`, `0x805bbf75`, `0x805bbfd4`
(`mov dword [rbx+0x1d0/0x1d4/0x1d8/0x1dc],0`). `805bbd30` runs once per context
(`ctx+0x4a0` once-flag), so the counter starts at 0 for every mode.

| # | address | instruction | value written | context |
|---:|---|---|---|---|
| 1 | `805bc5c1` | `mov [r12+4], eax` | `eax = old engine[mode].0x1d0` | `805bc3b0` submit loop, **every** qe, before the A/B branch. Counter is then incremented at `805bc5b9`. |
| 2 | `805bc64a` | `mov dword [r12+4], 0` | `0` | `805bc3b0` overflow branch: insert into `+0x80`, then `dec engine[mode].0x1d0` at `805bc653`. |
| 3 | `805bd860` | `mov [r15+4], eax` | `eax = old engine[mode].0x1d0` | aiod `805bd3b0`: drains a `+0x80` entry, re-sequences it, inserts into `+0x40` (`805bd876`/`805bd894`). |
| 4 | `805ba7ff` | `mov [rdi+4], eax` | `eax = old engine[mode].0x1d0` | `aio_multi_cancel` list-rebuild walk (unlink from `+0x80`, reinsert into `+0x40`). |
| 5 | `805bce49`, `805bce83` | `mov [rdi+4], r10d/r9d` | sequence of the neighbouring `+0x40` entry | `805bcd70` ordered insert (token-sorted), can copy a neighbour's sequence instead of the freshly assigned one. |

There is **no writer in the aiod that sets `qe+4 = 1` (or any 0/1 flag)**. There
is no writer at all of `qe+4` in the exit teardown or in `805bcac0`.

### Values for a fresh mode (counter = 0)

* Single mode (`cmd & 0x1000 == 0`, shared reqhdr) and batch mode (bit `0x1000`,
  one reqhdr per qe) both allocate `n` M_ZERO qes and run the same `805bc3b0`
  loop; the layout of the reqhdr does not affect `qe+4`.
* `qe[0] → 0`, `qe[1] → 1`, …, `qe[i] → i` when the qes go into the `+0x40`
  list and the ordered insert does not copy a neighbour's sequence.
* Writer #5 (`805bcd70`, decomp `*(int *)(qe+4) = *(int *)(neighbour+4)`) can
  overwrite that value when a qe is token-ordered before an existing `+0x40`
  entry, subject to the `engine[mode].0x180` window check (decomp
  `800... - neighbour_seq < engine[mode].0x180`). Early in a mode's life the
  counter is small, so a qe ordered before `qe[0]` can inherit **0**. Thus
  `qe+4 == 0` on `+0x40` is not limited to `qe[0]`; the exact count depends on
  descriptor token ordering. The exit failure applies to every such qe.
* A qe pushed into the `+0x80` overflow list gets `qe+4 = 0` **and** is on
  `+0x80` (consistent with the helper). For a non-negative limit the first qe is
  never overflowed: with `count == 0` the raw branch at `805bc5d6/805bc5e3`
  enters the A/B block (`test ecx,ecx; je 805bc5eb`), and `0 < limit` or
  `limit == 0` both select `+0x40` at `805bc5f6..805bc607`. (A negative
  `engine[mode].0x170` would send it to B consistently and close the bug, and
  the ordered-insert path at `805bc430` is likewise skipped for `count == 0`.)
* The counter is monotonic in practice: a `+0x80` insert does `+1` (assignment)
  then `−1` (`805bc653`), net 0; only `+0x40` inserts leave the counter
  incremented. The counter value 0 is therefore produced **only on the first
  `+0x40` insert after engine init** (the cancel rebuild cannot create it: a
  `+0x80` entry can only exist after at least one `+0x40` insert, so the counter
  is already ≥ 1). Writer #5 can then *copy* that 0 onto later `+0x40` entries;
  the value is an ordering key, not a unique id.

So the brief is half right — `qe+4` is a per-mode sequence, not a list flag —
but the failure is **zero-on-A**, not nonzero-on-in-flight: normally `qe[0]`
carries the 0, and `805bcd70` can copy it to later entries.

---

## 2. List insert / move trace (Task 2)

Two TAILQ heads per mode (`tqh_first`/`tqh_last`):

```
A (main queue)   engine + mode*0x10 + 0x40   (last at +0x48)
B (overflow)     engine + mode*0x10 + 0x80   (last at +0x88)
```

* **Submit** (`805bc3b0`): `lVar12 = engine + mode*0x10`; A tail insert at
  `805bc609..805bc619` (`[engine+mode*0x10+0x48]`); B tail insert at
  `805bc634..805bc643` (`[engine+mode*0x10+0x88]`) followed by `qe+4 = 0`
  (`805bc64a`) and `0x1d0--` (`805bc653`). The ordered insert `805bcd70`
  also targets A (`[param_4 + 0x40 + mode*0x10]`).
* **aiod walk** (`805bd3b0`): mode loop at `805bd550`, gate
  `cmp [engine+mode*4+0x1c0],0` (`805bd56d`), A head
  `mov rbx,[rax+r13]` (`805bd58f`, `rax = engine+0x40`, `r13 = mode*0x10`).
* **B drain**: `805bd7e8` loads `[engine+0x80+mode*0x10]`; removes the entry,
  assigns a fresh sequence (`805bd84d..860`) and inserts into A
  (`805bd876` via `805bcd70`, or `805bd894` tail). This is the **only** B→A
  move and it rewrites `qe+4`.
* **In-flight (`state==2`)**: the chunked/split path calls `805bef70` at
  `805bd6e9`, sets `state=2` at `805bd6ee`, and jumps to the finalize block
  **without unlinking** — the qe stays in A. The non-chunked paths
  (`805bd720`, `805bd77f`) remove the qe from A first, then set `state=2`
  (`805bd76e`/`805bd7d5`), so it is on no list while the blocking I/O runs.
  Nothing ever inserts an A qe into B. `805bef70` itself only builds
  `qe+0x28`/split state and never touches `qe+4` or a list.

Therefore `qe+4 == 0` **does not imply B**. The first A qe violates the
helper's assumption from the moment it is enqueued.

---

## 3. Exit teardown does not unlink it (Task 3)

`805bcef0` pass 1 reads the state without the per-mode lock and calls the
helper only for `state ∈ {1,2}`:

```
805bcf7b  r13 = obj->queue_ent[i]           ; count==1 path loops hdr->n
805bd00b  edx = [qe+0x38]                    ; batch path: 805bd073
805bd00e  cmp edx,1 / 805bd011 je -> 805bcfe0
805bd013  cmp edx,2 / 805bd016 jne -> next
805bd018..062  state 2: split release; qe->0x28 = 0
805bcfe3  call 805bcac0(qe, obj->mode, edx, engine)   ; state 1 and 2
805bcf60  same call from the batch path
```

`805bcac0` (prologue: `r14 = qe`, `r12 = mode`, `ebx = expected_state`,
`r15 = engine`):

```
805bcaf7  cmp dword [r14+4], 0
805bcafc  je  805bcb80                 ; qe+4 == 0  -> walk engine+mode*0x10+0x80
805bcb15  lea rax,[r15+rax+0x40]       ; qe+4 != 0  -> walk engine+mode*0x10+0x40
805bcb36  cmp [r12+0x38], ebx          ; unlink only on state match
805bcbc6  cmp [r12+0x38], ebx          ; (B branch)
805bcb41 / 805bcbcd  dec engine[mode].0x1c0   ; only on the list it searched
```

There is no fallback: if the searched list does not contain the pointer, the
function returns `3` (`uVar10 = 3` initial) and does nothing.

Pass 2 then iterates the qe array with **no state and no list check**:

```
805bd0c3  r13 = free type 0x81cf5df0
805bd0fd  r12 = obj->queue_ent[i]
805bd13a..151  mtx_destroy(hdr+0x20)
805bd186..1ac  fdrop(qe->0x40) if non-NULL
805bd0df  call 80e31770 (free)          ; free(qe) (batch path)
805bd202  call 80e31770 (free)          ; free(qe) (obj->count==1 / shared-hdr path)
805bd0e4  obj->queue_ent[i] = 0
```

Consequences:

* `qe[0]` (`qe+4 == 0`, `state == 1`, on A): helper searches B, does not find
  it, returns 3 without unlinking and without decrementing
  `engine[mode].0x1c0`. Pass 2 frees it. **A keeps a pointer to the freed
  qe[0].**
* `qe[1..n-1]` (`qe+4 != 0`, on A): helper searches A, finds them, sets
  `state=4`, unlinks, decrements `0x1c0`. They are freed by pass 2 but no
  longer linked. **The brief's feared case is closed.**
* Because the failed unlink never decrements `0x1c0`, the aiod's per-mode gate
  (`805bd56d`) stays open: `0x1c0 >= 1` forever, even after the qe is freed.

---

## 4. The later use (deterministic consequence)

The aiod is the primary consumer of A. On its next pass it executes, for the
mode in question:

```
805bd56d  cmp [engine+mode*4+0x1c0],0 ; != 0 because the unlink failed
805bd58f  mov rbx,[engine+0x40+mode*0x10]   ; rbx = freed qe[0]
805bd5d1  mov rax,[rbx+0x18]                ; qe->common  (attacker-controlled if reclaimed)
805bd5d5  mov rax,[rax+8]                   ; common->proc
805bd5d9  mov [r15+0x10],rax                ; worker slot
805bd5dd  mov eax,[rbx+0x38]                ; qe->state
805bd5e0  cmp eax,2 ; je 805bd630           ; -> split path, r15=[rbx+0x28]
805bd5e5  cmp eax,1 ; jne 805bd5c0          ; -> else advance
805bd5ea..623  target_aio_procs check       ; derefs qe->0x18->8
805bd682..    state-1 request path          ; qe->0x10 desc, qe->0x08 token, qe->0x20 hdr
```

`805bd630` is the split path: `r15 = [rbx+0x28]` (fake split), then
`cmp byte [r15+0x4a],0` / `[r15+0x49]`, and eventually the I/O dispatch. The
finalize block reached from A is the same one the prior reports decoded:

```
805bda30  r13 = [rbx+0x20]            ; fake hdr
805bda43  lea r14,[r13+0x20]; mtx_lock(controlled+0x20)
805bdd80  r12 = [rbx+0x10]            ; fake desc
805bdfbf  rdi = [rbx+0x40]; 805bf120 ; file status query / fdrop target
805be1da  mtx_lock(hdr+0x20)
805be205  dec dword [r13+4]           ; decrement at controlled+4
805be209  mov dword [rbx+0x38],3      ; write into freed qe
805be219..233  lock xadd [file+0x28],-1; if 1 -> fdrop(file)
```

A second, synchronous use exists: a sibling `aio_submit_cmd` that takes the
ordered-insert path calls `805bcd70`, which walks A (`805bcda0..805bcddd`) and
loads `[rbx+4]` / `[rbx+8]` of the freed entry (`805bcdbf`, `805bcdf6`,
`805bce02`) before doing the insert. That is a UAF read inside the sibling's
syscall, without waiting for the aiod.

Wake-up: `aio_submit_cmd` does `cv_broadcast(0x8370f2f0)` at `805bb16a`; the
aiod waits on the same global at `805bdd37`. So **any** `aio_submit_cmd` on the
console wakes the engine that owns the dangling entry.

---

## 5. Trigger / reachability (Task 4)

### 5.1 Syscall

`aio_submit_cmd` = syscall 669, handler `805ba970`, no `cap_check`. Parameters:
`cmd & 0xfff ∈ {1,2}` (`805baa16`/`805baa1f`), `mode ∈ {1,2,3}`
(`805baa9a..aa3`), `n ∈ [1,0x80]` (`805baa75`), `desc` array `n*0x28`
(copyin-checked). `aio_submit` (661) and `aio_create` (668) are
`syscall(0)` stubs, so 669 is the only submit form.

The qe is queued `state=1` **even if the private file ioctl `0x80089169` fails**:
on the failure path `805bc57c/805bc58c` the token is set to 0 and the code still
reaches the sequence assignment and the A/B insert. The fd only has to be
`fget`-able (the ioctl result is irrelevant to the dangling-entry state). Any
fd the caller owns (pipe, socket, pfs file) is enough to create the queued qe.

### 5.2 The one-shot condition

The vulnerable qe is the **first `+0x40` insert in a mode whose
`engine[mode].0x1d0` is 0**, i.e. the first AIO submission in that mode since
the engine context was initialised. The engine is created lazily by the first
`aio_submit_cmd` on a context (`805baa...` → `805bbd30`), and `805bbd30` zeroes
all mode counters and refuses a second init (`ctx+0x4a0`). The counter is
monotonic afterwards, so the counter value 0 is **one-shot per context/mode**;
`805bcd70` can copy that 0 field onto a few later entries while the counter is
still inside the `0x180` window (§1). On a fresh boot, the attacker's first 669
call in an unused mode satisfies it. There are a few contexts (`8370f320`,
`83710418`, `8370fe70`, `8370f8c8`), and three modes each, so a handful of
deterministic shots exist per boot.

Mode 1/2/3 counters are independent: a sibling can use mode 3 for the blocking
requests while the victim uses mode 1, leaving mode 1 at 0.

### 5.3 Keeping the qe queued through `fdescfree`

The free→use is deterministic once the qe is still in A at teardown. The only
ordering requirement is that the aiod not dequeue it before the process-exit
drain adds the proc to `target_aio_procs` (`837109c0`):

* `fdescfree` calls the `process_exit` drain `805be8e0` first
  (`80e0fced`), which inserts the exiting proc into `837109c0`
  (`805be961..997`) and then msleeps only while
  `engine+0x4c0`/`engine+0x538` equals that proc.
* After that, the aiod's state-1 path checks `target_aio_procs`
  (`805bd5ea..623`) and **skips** a state-1 qe of the exiting proc without
  unlinking it (advance at `805bd5c0`). So once the drain has inserted the
  proc, the qe stays `state=1` and linked.
* The aiod can be kept away from mode 1 by occupying its workers with a
  blocking request in another mode (the drain then sees the sibling's proc in
  the worker slot, not the victim's, and proceeds immediately to the
  teardown). The attacker controls when that blocking I/O completes, so it can
  be released **after** the teardown has freed the qe.

If the aiod dequeues the qe before the drain, it removes it from A (non-chunked)
and there is no dangling entry. That is the only race; a sibling/same-context
blocker removes it. (A chunked/`state==2` qe is also in A, but the drain waits
for the worker processing it, so it is normally unlinked before teardown; the
reliable case is `state==1`.)

### 5.4 Reclaim

* qe `malloc(0x58)` = 88 bytes, malloc type `0x81cf5df0` (`805bae25`), M_ZERO;
  free type `0x81cf5df0` (`805bd0c3`). Zone class 128 (prior inventory: class 3,
  63..126 bytes).
* The exiting proc is terminal (sys_exit / sigexit / exec failure / kthread
  exit), so it cannot be the reclaimer. A **sibling/another uid-1 process**
  reclaims the 88-byte chunk with a 0x58..0x7e allocation (prior carriers:
  `bind(120)`, `msgsnd`, `IP_MSFILTER`, etc.), then releases the blocker or
  calls `aio_submit_cmd` (global cv `8370f2f0`) to make the aiod walk the list.
* For the aiod to walk the **same** A list, the sibling must share the engine
  context/appid; for the heap reclaim and the cv wake, any uid-1 process works.

### 5.5 WebContent

Syscall 669 is ungated and callable from uid-1 WebContent. The trigger needs a
process exit with a queued first-in-mode request and a peer to hold the aiod /
reclaim / wake. A second renderer/child with the same appid supplies the
shared engine; a same-uid helper supplies the zone-128 spray. No hardware
device beyond an owned fd is required for the queue state.

---

## 6. Primitive and safe oracle (Task 5)

**Primitive.** Controlled `qe+0x18` → arbitrary read of `[ctrl+8]` into the
worker slot (`805bd5d1/805bd5d5/805bd5d9`); controlled `qe+0x38` selects the
split path (`qe+0x28`) or the request path (`qe+0x10` desc, `qe+0x20` hdr,
`qe+0x40` file), and the finalize block gives the same class as the known
Prolapse qe reclaim: `mtx_lock(ctrl+0x20)`, `dec dword [ctrl+4]`, `fdrop(file)`
via `[file+0x28]` (with a fake `f_ops` release when the count hits 1). The
synchronous `805bcd70` walk additionally gives an in-syscall read of
`qe+4`/`qe+8`.

**Safe oracle O1 (userland, no reclaim, no panic) — cancel differential.**
`aio_multi_cancel` (666) uses the *same* helper with `expected_state = 1`
(`805ba4fb`, `805ba50d`, call `805ba515`), and only sets
`hdr->cancelled`/the output status when the helper returns 0 (`805ba51a`).
So, with the aiod held off:
1. submit object A = first submission in the mode (`qe+4 == 0`, on A);
2. submit object B = a later submission in the same mode whose `qe+4` is
   nonzero (e.g. a token larger than A's, so it is tail-inserted with seq 1
   rather than inheriting 0 via `805bcd70`);
3. cancel both ids.

A's helper searches `+0x80`, returns 3, and A's request is **not** cancelled
(it later completes; its per-id output is not set to 4). B's helper searches
`+0x40`, finds it, sets `state=4` and the request is cancelled (output 4 at
`805ba647..64b`). This proves the helper's `qe+4` list misselection on real
hardware without dereferencing freed memory or reclaiming anything.

**Safe oracle O2 (exit-specific, read-only).** After the victim exits, read
`engine + mode*0x10 + 0x40` with a debugger (or a controlled kernel read). If it
still equals the freed qe[0] address while `engine + mode*4 + 0x1c0 != 0`, the
dangling entry is confirmed with no execution of the aiod and no reclaim.
Control: an object whose qe has a nonzero sequence is correctly unlinked, so
the head is NULL/advances.

**Panic-class O3 (only after O1/O2).** Reclaim the 88-byte chunk with a fake
qe, release the blocker / submit, expect a fault in `805bd5d1`/`805bd630`/
`805be1da` or a controlled `fdrop` — not a clean errno. Run with a control
(second submission, nonzero sequence) so a panic is attributable.

---

## 7. What would close this / caveats

1. **One-shot:** the *counter value* 0 is produced only on the first `+0x40`
   insert per engine context/mode, and `805bcd70` can copy that 0 field onto a
   few nearby entries while the counter is inside the `0x180` window. If the
   context has already served enough AIO requests in that mode, the bug is not
   reachable there. Verify on hardware that WebContent's context/mode is fresh
   (modes are independent).
2. **Exit ordering:** the qe must still be in A when `805bcef0` runs. The
   sibling-blocker chain in §5.3 is the deterministic way; without it, the aiod
   can dequeue the qe first and the bug does not manifest.
3. **Same context:** the aiod sees the per-context engine; the sibling that
   blocks the aiod / shares the lists should be in the same appid context. The
   heap reclaim and the global cv wake do not require it.
4. **Accurate model:** do not use the prior reports' "+0x80 is the in-flight
   list" claim. `+0x80` is the overflow list; `state==2` qes are in `+0x40`
   (chunked) or detached (non-chunked).

If caveat 1 fails on a used context, this becomes a (c)-style one-shot
post-boot bug rather than a repeatable primitive; the static dangling-list
mechanism itself is not in doubt.

---

## 8. Address appendix (14.00)

```
qe+4 writers
  engine init zero: 805bbeb1 805bbf19 805bbf75 805bbfd4  (0x1d0+mode*4)
  submit seq:       805bc5c1  (old 0x1d0) ; counter++ 805bc5b9
  submit overflow:  805bc64a  (0) ; counter-- 805bc653 ; B tail 805bc634..643
  aiod B->A:        805bd860  (old 0x1d0) ; 805bd84d..858
  cancel rebuild:   805ba7ff  (old 0x1d0)
  ordered insert:   805bce49 / 805bce83 (neighbour seq)
qe+4 reader
  805bcaf7  cmp dword [r14+4],0 ; 805bcafc je +0x80 branch
lists
  A: engine+mode*0x10+0x40 (last +0x48)  ; submit 805bc609..619
  B: engine+mode*0x10+0x80 (last +0x88)  ; submit 805bc630..643
  aiod A head 805bd58f ; gate 805bd56d ; B drain 805bd7e8..894
  aiod state==2: chunked 805bd6e9..6ee stays in A ; non-chunked 805bd720/805bd77f
exit teardown 805bcef0
  pass1 state read 805bd00b / 805bd073 ; helper calls 805bcfe3 / 805bcf60
  helper 805bcac0: 805bcaf7 ; A branch 805bcb15 ; B branch 805bcb90 ;
                    state cmp 805bcb36 / 805bcbc6 ; dec 0x1c0 805bcb41 / 805bcbcd
  pass2 free 805bd0c3..0e4 ; free(qe) 805bd0df (batch) / 805bd202 (count==1) ; no state test
aiod use of freed qe
  805bd58f mov rbx,[engine+0x40+mode*0x10]
  805bd5d1 mov rax,[rbx+0x18] ; 805bd5d5 [rax+8] ; 805bd5d9 [r15+0x10]
  805bd5dd mov eax,[rbx+0x38] ; 805bd5e0/5e5 state branches ; 805bd630 split
  805bd5ea..623 target_aio_procs (837109c0) skip
  805bda30 r13=[rbx+0x20] ; 805be1da lock hdr+0x20 ; 805be205 dec [hdr+4] ;
  805be209 qe->0x38=3 ; 805be219..233 fdrop(qe->0x40)
synchronous walk
  805bcd70: 805bcda0..cddd walk A ; 805bcdbf/805bcdf6/805bce02 read qe+4/+8
drain / wake
  805be8e0 process_exit ; 805be961..997 insert proc into 837109c0 ;
  805be9b0/805bea1b cmp engine+0x4c0/+0x538, msleep
  805bb16a cv_broadcast 8370f2f0 ; 805bdd37 cv_wait 8370f2f0
cancel oracle
  aio_multi_cancel 805b9f80 ; state==1 gate 805ba4fb ; call 805ba515 ;
  success-only status 805ba51a ; cancelled status write 805ba647..64b
```
