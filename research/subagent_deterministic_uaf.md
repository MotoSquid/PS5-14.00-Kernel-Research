# Deterministic UAFs — definition and audit of the PS5 14.00 WebContent surface

**Status:** static research note, 2026-12-01. No hardware touched, no probes run,
nothing committed or published. Only this file was created.

**Question (from the project lead's contact):** "UAFs without races or TOCTOU
involved. Deterministic ones." What class is that, and does such a bug exist in
the surface reachable from a sandboxed WebContent process (uid 1) on PS5 14.00?

**Target:** `dump/kernel_1400/kernel_1400.elf` (Sep 9 2026, `J03984597`),
unslid text base `0xffffffff80210000`, file offset `VA − 0xffffffff80210000 +
0x10000`. Later-build oracle `dump/kernel.elf` (Oct 27 2026, `J04018345`) used
only where a fix delta is named. Every address below was re-read with capstone
(`research/kd.py`); the Ghidra decompiles in `dump/ghidra_out/syscalls/` and
`dump/tmp_audit/out/` are used as navigation only.

**Prior work this builds on:** `audit_sony_objects.md`, `unaudited_surface.md`,
`kernel_landscape_1400.md`, `subagent_uaf_scan.md`,
`subagent_uaf_field_frees.md`, `subagent_uaf_sony_tables.md`,
`subagent_aio_sony.md`, `subagent_kqueue_scm.md`, `subagent_uaf_network.md`,
`subagent_protoref_async_free.md`, `blockpool_analysis.md`,
`free_stack_analysis.md`, `imo_grow` design, `hardware_results.md`, `AGENT.md`.

---

## 0. Bottom line

1. **"Deterministic UAF" is a precise class, not just "a UAF that is easy to
   hit".** It means the dangling reference is created by the program's *control
   flow* — a lifetime invariant is violated on a single, reproducible execution
   path — rather than by the interleaving of two threads. The free and the use
   are ordered by program order, not by a race.
2. **The Sony handle families are deterministic-safe.** `evf_*` and `osem_*`
   have a correct shared/exclusive id-entry lock, an explicit named/unnamed
   distinction, a refcount, and a waiter drain. `namedobj_*` has no refcount but
   removes the id entry (and bumps its generation) before the free. No
   deterministic UAF is present in either. §3.1 gives the full instruction-level
   proof, plus the one latent asymmetry that would become a one-call UAF if a
   future path ever opened an unnamed object by handle.
3. **Every currently-live Sony UAF in the tree is race/timing-gated, not
   deterministic.** The netcontrol `so_peer` links, the netcontrol notify slot,
   the `EVFILT -15` hook, and the AIO Prolapse identity gap all require a second
   actor or a specific interleaving. They are exactly what the contact's advice
   says to stop chasing *if* the goal is a deterministic bug.
4. **Three real deterministic lifetime defects exist, and none is reachable for
   a WebContent R/W primitive today:**
   - `budget_delete(id)` frees a `budget` while a live kqueue still holds it at
     `kq+0x120` (clean deterministic UAF, cred-gated). §4.1.
   - `blockpool_unmap` ignores `entry->offset` and frees container pages
     `[0,len)` instead of `[O/64K, …)` — a deterministic wrong-page /
     physical-page UAF (DMEM/authid-gated). §4.2.
   - `free_stack` frees anonymous pages of an object selected by the user `rsp`
     — deterministic, no credential check, but hardware probes 132/133 closed it
     as a non-weaponisable page UAF (allocator discipline). §4.3.
5. **No candidate in this report justifies a new hardware probe.** If a boot is
   spent anyway, spend it on *gate confirmation* (§5.3), not on an exploit
   attempt.

---

## 1. Definition: what "deterministic UAF" means in a kernel

### 1.1 Formal statement

A use-after-free is a pair of events on one object `o`:

* `F`: `o`'s storage is returned to its allocator (or its pages are freed);
* `U`: a read, write, or indirect call through a pointer that still names `o`.

The pair is a **deterministic UAF** if there is a *single-threaded* execution
path on which `F` happens and a reference to `o` remains in a location that the
program will still treat as live, and `U` is reached later by the program's own
control flow. "Single-threaded" means: no second user thread, no kernel worker,
no interrupt, no callout, no timer is needed to create the dangling reference or
to reach `U`. The bug is a *lifetime invariant violation*, not a synchronisation
failure.

It is a **racy UAF** if `F` and `U` can only be ordered by an interleaving that
the program does not serialise: `F` on thread A, `U` on thread B, no lock or
reference count that gives a happens-before edge. The dangling reference may
exist only inside a window that the scheduler must land in.

It is a **TOCTOU UAF** if a check and the later use of the same object/state are
separated by a point at which another agent (a second thread, or a user page that
faults and can be rewritten) can change the state; the "use" is then made against
a version the check did not validate. A TOCTOU whose change is a free is a
subtype of racy UAF. It is not deterministic because the second agent is
load-bearing.

Practical test used throughout this report:

> If you stop the world after the free and ask "does any still-live structure
> name this object?", and the answer is yes *by construction*, it is
> deterministic. If the answer is "only if another thread got there first", it
> is racy.

A useful corollary: a deterministic UAF does **not** imply a deterministic
*reclaim*. The dangling reference is deterministic; whether attacker-controlled
bytes land in the freed slot may still depend on allocator state (see `imo_grow`
and `free_stack` below). Determinism is about the lifetime bug, not about the
heap shaping.

### 1.2 The common deterministic patterns

| # | Pattern | Invariant broken | Kernel-generic example |
|---|---|---|---|
| D1 | **Unconditional free after a state change while a persistent structure still references the object** | "a live pointer/table entry implies a reference" | `delete(obj)` frees `obj` but a list node, handle, or field still points at it |
| D2 | **Double free on an error path** | "each allocation is freed exactly once" | free in a cleanup label that both the success and the failure path reach; callee frees and caller frees again |
| D3 | **Refcount underflow (not a race)** | "count == number of references" | an error path drops a reference it never took, or drops twice for one reference; count wraps to a huge value and the object is freed early |
| D4 | **Saved pointer in a long-lived object outlives the free** | "a raw pointer implies ownership or an invalidation protocol" | `socket->peer`, `kqueue->budget`, `pipe->sigio`, `vnode->v_object`, `proc->p_ucred`, `sock->cache` |
| D5 | **Free-then-use in the same syscall path** | "the object is dead after free" | `free(p); … p->field` / `call [p+8]` on one path |
| D6 | **Freeing an object another persistent object owns a raw pointer to** | same as D4, but the free is in a different subsystem/syscall | `budget_delete` frees a budget a kqueue references; `netevent` frees a process entry whose slots a socket caches |
| D7 | **Lookup returns a freed entry** | "table lookup validates state/identity" | a handle table with no `state == LIVE` test, a stale hash node, a freed list entry returned by `lookup()` |

Two adjacent classes are often lumped in but are **not** deterministic in this
sense:

* **Handle ABA / generation wrap.** A stale handle that aliases a *live* new
  object (e.g. a 3-bit generation) is a capability confusion. It only becomes a
  UAF if the aliased object is freed while a *different* live reference exists;
  that second reference or the wrap timing usually reintroduces a race.
* **Failure-path UAF.** A dangling pointer that is only created when an
  allocation fails is deterministic *as code*, but not *as a trigger* — the
  attacker must first force a specific allocator failure (`imo_grow`).

### 1.3 Why the distinction is worth making

* **No scheduling control needed.** WebContent can create threads (`thr_new`)
  but its CPU placement and the kernel's worker/timer interleavings are not
  reliably controllable; a deterministic bug needs neither.
* **A reproducible oracle.** "Run sequence S; the kernel faults or the freed
  object's bytes are observably reused" is a clean positive. Race bugs need
  repetition and produce false negatives.
* **Union with heap grooming.** Deterministic free lets you allocate N objects
  of the target size, free one, allocate the attacker object, then trigger the
  use — all in one thread. That converts a UAF into type confusion or a
  controlled call.
* **It survives KASLR-independent.** The bug is a lifetime bug; no leak is
  needed to *create* it (a leak may still be needed to *aim* a write).

### 1.4 What a deterministic UAF still needs

A complete WebContent primitive needs the object to be (a) reachable without a
credential/capability gate, (b) freed on a path the attacker can invoke, (c)
still referenced by something the attacker can make the kernel use, and (d)
reclaimable in the same malloc zone with bytes the attacker controls. A defect
that meets (a)–(c) but not the gate is a *kernel* bug, not a sandbox primitive.

---

## 2. Surface and method

### 2.1 Reachable set

* 737 sysent rows in `dump/sysent_1400.csv`; 326 exported `libkernel_web`
  stubs in `document/en/ps5/src/firmware/offsets/libkernel_web_stubs.js`.
* WebContent is `uid 1`, `is_in_sandbox = 1`; the sandbox filter is per-number
  and not uniform. Confirmed reachable numbers used here: `namedobj_create`
  (557), `randomized_path` (602), `is_in_sandbox` (585), standard sockets
  (97/98/104/105/106/118/133/134/135), `kqueue`/`kevent` (362/363), `open`,
  `mmap`, `thr_new` 455. Confirmed denied: `jitshm_*` (533/534),
  `regmgr_call` (532), `dlsym` (591). Unprobed (candidate): `evf_*`
  (538–546), `osem_*` (549–556), `blockpool_*` (653–657/673), `kqueueex` (141),
  `thr_*` ucontext (632–635), `budget_*` (568–571, no stub), `rdup` (603).
* "No cred gate" was checked per handler by looking for `cap_check`
  (`0x80d052d0`), `priv_check`, `cred+0x60/0x68` bit tests, and authid
  compares (`0x808110e0` etc.). Numbers with a gate are named as such.

### 2.2 What was read

* All decompiled handlers for the requested families:
  `sys21a…sys222`, `sys225…sys22e`, `sys28d/28e/28f/291/2a1`, `sys8d`,
  `sys16a/16b`, `sys268/278/27a/27b`, `sys238/239`, `sys252/258/275/276`,
  `sys190…198`, `sys1e2/1e3`, `sys2d7`, plus the socket/netcontrol handlers.
* The two systematic sweeps already in the tree:
  * `subagent_uaf_scan.md`: 721 sysent rows → 445 handlers → 4,437 functions,
    same-function free/use with dominance filtering. **No reachable
    general-malloc same-function UAF**; the one real double-free
    (`if_clone_attach`, `0x80d80cb0`) is init-only.
  * `subagent_uaf_field_frees.md`: whole-image field index (438,901 accesses),
    cross-function stale-field pass. The only surviving stale-field uses are on
    `struct socket` (`so_peer`), all race-gated.
* Targeted disassembly of every address quoted in §3/§4 and of the free/use
  helpers (`805a2020/2520/2540/2560/2570/25f0/2620/29e0`, `80ba2af0/2aa0/2ac0/
  2c90/3000`, `80dd7e70`, `80e3e6e0`, `80e31770`, `80e314c0`,
  `806cf300/806cf8a0`, `80e75020/80e757e0`).

### 2.3 Naming

`S` = per-process id table (`proc+0xc48`, `idt`). An id entry is 0x30 bytes;
`entry+0x22` is a 1-bit "came from create/open" flag; `entry+0x26` is state
(3 = live); `entry+0x28` is a 16-bit generation of which the handle uses 3 bits.
`0x805a2620` takes the entry `sx` **shared** and returns the object;
`0x805a29e0` takes it **exclusive**; `0x805a2570` is the entry-free
(`state=1`, `gen++`, `entry->object=0`); `0x805a25f0` releases the `sx`.
Object free is `malloc`-family `free` `0x80e31770`; `fdrop` is `0x80937700`.

---

## 3. Family-by-family findings

Legend: **[C]** confirmed by instruction; **[H]** hypothesis; "safe" means a
deterministic UAF was looked for and the invariant holds.

### 3.1 `evf_*` (538–546) and `osem_*` (549–556) — sound **[C]**

This is the family most likely to hide D1/D3/D4, so the full argument is given.

**Object.** `evf`: `malloc(0x58, M_WAITOK|M_ZERO)` at `0x80dd8198/0x80dd81a2`;
name `malloc(0x20)` at `0x80dd812d/0x80dd8145`. Fields: `+0x00` event bits,
`+0x08` mtx, `+0x20` lock word, `+0x28` cv, `+0x38/+0x40` waiter TAILQ,
`+0x48` flags (`0x100` named, `0x1000` dead), `+0x4c` waiters,
`+0x50` refcount. `osem` is the analogue at `+0x18/+0x40/+0x44/+0x48/+0x4c/
+0x50/+0x54`.

**The reference model.** A *named* object is registered in the global name
registry (`0x80ba2af0`) and starts at refcount 1 (create's reference); every
`open` adds 1 under the registry lock (`0x80ba3000` returns with the lock held,
`0x80dd8920` increments `+0x50`, then `0x80ba2ac0` unlocks). An *unnamed*
object starts at refcount 0 and is **not** in the registry, so `open` — which is
name-based (`0x80ba3000(name, 0x110, &out)`) — can never reach it.

**Why D1 cannot fire on a named object.** `evf_delete` (`0x80dd8310`):
`0x805a2620` (shared `sx`) → `0x805a2560` tests flag bit 0 (`0x80dd835d`,
`80dd8362`); if the handle is an *opened* handle it unlocks and returns 1
(`0x80dd836f`) — delete is creator-only. For a creator handle it drains
(`0x80dd8386` → `0x80dd7e70`), releases the shared lock, re-acquires exclusive
(`0x805a29e0`, `0x80dd83a3`), frees the id entry (`0x805a2570`, `0x80dd83c0`),
then:

```
80dd83bc  mov  r14,[rdx+8]          ; entry->name
80dd83ce  test byte [rbx+0x49],1    ; object flag 0x100 = named
80dd83d2  je   0xffffffff80dd83fd   ; unnamed -> free unconditionally
80dd83df  call 0xffffffff80ba2c90   ; remove name node (returns with lock)
80dd83e8  dec  dword [rbx+0x50]     ; refcount--
80dd83eb  setne r15b
80dd83f1  call 0xffffffff80ba2ac0   ; unlock name registry
80dd83f8  test r15b,r15b
80dd83fb  jne  0xffffffff80dd841c   ; still referenced -> do NOT free
80dd840a  call free(name)
80dd8415  call free(object)
```

The free is therefore *guarded by the refcount* for the only objects that can
have extra references. `evf_close` (`0x80dd8a80`) is the mirror: it is
opened-only (`0x805a2560` at `0x80dd8acd`, `0x80dd8ad8`), frees its id entry
(`0x80dd8ae4`), takes the name lock (`0x80dd8af7`), decrements under it
(`0x80dd8afc`), and frees only when the new count is 0 (`0x80dd8b0d`,
`0x80dd8b24/0x80dd8b2f`). The last drop is serialised by the name lock, so the
two paths cannot lose an update.

**Why the unnamed branch is still safe.** It is reached only by a creator
handle; the object is not in the registry and no `open` can create a second
reference; the object starts at 0 and nothing else increments it. So
`free(object)` has exactly one owner.

**Why the waiter drain is not a race in disguise.** `0x80dd7e70` holds the
object mtx (`obj+0x20`), sets `flags |= 0x1000`, unlinks the waiter TAILQ and
`cv_broadcast`, then loops while `obj+0x4c != 0`, releasing the mtx in
`cv_wait`; the waiter decrements `obj+0x4c` under the same mtx
(`0x80dd7908`), signals the cv (`0x80dd791a`) and only then unlocks
(`0x80dd7928`) — see `0x80dd78f7…0x80dd7928`. After the unlock it only writes
the stack timeout to user memory (`0x80dd7939`), never the object. The drain re-checks `obj+0x4c` after re-acquiring
the mtx (`0x80dd7ebb/0x80dd7edd`), so a late waiter either observes the dead bit
at `0x80dd7549` and returns `0xd` before incrementing, or incremented before the
dead bit and is counted. No window exists in which the free runs with a live
waiter.

**Why the id table cannot hand out a freed entry.** `0x805a2620` validates the
full handle (slot + 3 gen bits) at `0x805a2708…0x805a2718`, re-checks the owner
token after taking the `sx` (`0x805a277b`), then requires `state == 3` and
`object != NULL` (`0x805a2721`, `0x805a27ef`). `0x805a2570` sets `state=1`,
increments the generation (`0x805a25c9`) and clears `entry->object`
(`0x805a25d2`) *before* the object free. A second delete/close with the same
handle fails the generation compare. The 3-bit generation can only alias a
*live* entry after 8 slot reuses; the aliased entry is a different live object,
so the operation is a capability confusion (same family), not a UAF.

**Latent asymmetry (not a bug today).** The unnamed branch of delete has no
refcount test. It is safe only because unnamed objects are unopenable. If any
future syscall installs a second id entry for an existing handle (e.g. an
`open_by_handle`, a debug consumer, or the PS4-era `namedobj_create_ex`
consumer), the unnamed delete becomes a one-call deterministic UAF. Record this
as the invariant to re-check after any firmware change, not as a live defect.

`osem_delete` (`0x80e3eb80`) has the identical structure (`0x80e3e6e0` drain,
`+0x45` named bit, `+0x54` refcount, frees at `0x80e3ec7a/0x80e3ec85`);
`osem_open`/`osem_close` (`0x80e3f030`/`0x80e3f190`) are the analogues.

**Reclaim note (if it ever regressed).** Both objects are `0x58`/`0x60` bytes →
malloc zone 128, the same zone as a 128-byte `IP_MSFILTER` source list, which is
filled verbatim from user memory. So a hypothetical evf/osem UAF would be
trivially reclaimable with controlled bytes.

### 3.2 `namedobj_create/delete` (557/558) — sound for UAF **[C]**

Handler `0x80cec8b0`; record `malloc(0x18)` at `0x80cec963/0x80cec96d`, name
`malloc(0x20)`, type `(u16)subtype | 0x1000` (`0x80cec996…0x80cec9a6`). No
refcount and no open. `0x80ceca30` does `0x805a29e0` (exclusive lookup),
`0x805a2570` (entry free + generation bump), unlock, then frees `rec->name` and
`rec`. A second delete with the same handle fails the generation compare; a
stale handle that aliases a new live record after 8 reuses operates on the new
record (same type only). There is no persistent structure that owns a raw
pointer to the record: the id table entry *is* the only owner and is cleared
first. The record's `+0x10` qword is uninitialised but never read by the kernel
on 14.00 (the PS4 consumer `mdbg_service` is gated/lethal), so it is not a
lifetime bug either.

Type isolation was checked by enumerating every `id_set` call site and its type
immediate: `0x160` AIO, `0x110` evf, `0x120` osem, `0x2000` budget/dynlib,
`0x8010` acinfo/fgcinfo, `0x8001/0x8002/0x8004` ipmi. All have bit 12 clear;
`namedobj` always sets bit 12, so it cannot forge one of them.

### 3.3 `blockpool_open/map/unmap/batch/move` — deterministic but gated **[C]/[H]**

See §4.2 for the candidate. Two structural facts matter for the class:

* `blockpool_unmap` is **idempotent**, so repeated unmap is *not* a
  deterministic double free. The core `0x80bb6710` reads the page-array slot at
  `0x80bb67ac`, extracts `[31:30]` as a state (`shr eax,0x1c; and eax,3`), skips
  state 0 (`0x80bb67b8 je 0x80bb67a0`), frees state 1 (`0x80bb67bf…`), and
  panics on any other value (`0x80bb6832`). The free path zeroes the slot
  (`0x80bb67c2 mov dword [rbx],0`). A second unmap therefore sees 0 and does
  nothing.
* Every entry point requires `entry->object->type == 0x0b` (`0x80bb786a`,
  `0x80bb804e`), and only `mmap_dmem` (628) creates such a mapping; it rejects
  nonsecure WebCore at `0x80811260` with the string at `0x815ace67`.
  `blockpool_open` (653) returns a `bpoolfd` with no `d_mmap`, so it cannot
  create the entry itself.

### 3.4 `kqueue` (362) / `kevent` (363) / `kqueueex` (141) — sound for deterministic UAF **[C]/[H]**

* `kqueue`/`kqueueex` create the kqueue with `malloc(0x128)`
  (`0x8051b571` / `0x8051b56c`) and install it in an fd; `kqueue_close`
  (`0x8051d5c0`) unlinks and frees. The old P2JB `cr_ref` leak is fixed: the
  `copyinstr` error path does `crfree` at `0x8051b6xx` before freeing.
* The `kqueueex` fd/`falloc` ordering race (`falloc` publishes the fd before
  `finit`, and Sony's `kern_close` bypasses the `badfileops` guard) is a
  logic/DoS bug only: `falloc` holds an extra reference, so exactly one
  `kqueue_close` runs (`subagent_aio_sony.md` §4.2). Not a UAF.
* The only kqueue UAF hypothesis is Sony `EVFILT -15` ("kq hrt"): the detach
  path calls the Sony timer cancel `0x80cece10` (no taskqueue drain) and frees
  the `malloc(0x68)` hook while an expiry task may already be queued; the worker
  reads `ta_func`/`ta_context` out of the freed hook. The free is unconditional,
  but the *use* is by the taskqueue worker, so reaching it requires the timer to
  have fired and the worker not to have run yet. Probes 104–107 showed the
  worker beats userland into that window. **This is timing-gated, not
  deterministic** (even though the cancellation bug is a real missing `drain`).
* `kevent`'s knote array/lookup (`0x8051db50`) was checked in
  `subagent_uaf_scan.md` §4.1: the free in one iteration is followed by a loop
  head that re-loads the slot, so the "reuse" is a different object.

### 3.5 `thr_get_name` / `thr_*_ucontext` (616, 632–635) — sound for UAF **[C]**

* `thr_set_ucontext` (635) is `mov eax,0x4e; ret` at `0x80641d70` (ENOSYS).
* `thr_get_ucontext` (634, `0x80641b20`) looks the thread up by `(tid, pid)` with
  `0x80dbacf0`, copies the context while holding the thread lock, and re-looks-up
  after any `msleep`; it never holds a thread pointer across a free without
  re-validating it. `thr_suspend_ucontext` (632, `0x80641810`) does the same
  re-lookup + pointer compare (`0x806418e2`), and `thr_get_name` copies the
  name under the thread lock (`0x80b663f0` at `0x806416d2`, unlock at
  `0x806416e6`). The cross-process fallback in `thr_get_name` is cred-gated
  (`0x80810f20` at `0x80641747`).
* No syscall in this family frees a thread object. Thread teardown is in
  `thr_exit`, which does not hand a pointer to userland.

### 3.6 Sockets / `netcontrol` (99) / `netabort` (101) / `socketclose` (114) — deterministic clear, racy readers **[C]**

* `socketclose` (114, handler `0x80938490`) is literally `kern_close(td, fd)`
  (`0x80938260`) — no extra reference is taken or dropped.
* `netcontrol` cmd `0x20000024` (`0x80738860`) installs a bare bidirectional
  `so_peer` link (`A+0x448 = B`, `B+0x448 = A`, `A+0x444 = fd(B)`) and drops
  both `fget` references (`0x80738a2f/0x80738a46`). The free funnel
  (`sodealloc` `0x807107c0`) clears both directions under the bnet mutex
  (`0x807108ea mov [peer+0x448],0`; `0x807108fc mov [so+0x448],0`) and drains the
  callout (`0x807108d6`, `0x80710920`) before the zone free at `0x8071017c`.
  Therefore closing B does **not** leave A dangling. The surviving bug is that a
  reader captures `r14 = [so+0x448]` *before* the clear and uses it after
  (`0x80715c94` → `0x80715d3c`; `0x80b2d7d1` → `0x80b2d82f`; callout
  `0x80738a90`) — a race with `sodealloc`, not a deterministic stale field.
  `subagent_protoref_async_free.md` shows TCP can move the free to the input
  thread via `SS_PROTOREF` (0x4000), which widens the window but does not remove
  the need for an interleaving.
* The netcontrol notify slot (`0x80cf3a70` / use at `0x80cf3bce`) is the same
  shape: a bare `struct socket *` read out of a table after both locks are
  dropped. The Oct build adds `fhold`/`fdrop` (`0x80cf60dc`/`0x80cf627c`), which
  is evidence the 14.00 shape is a defect, but the use-after-unlock needs a
  concurrent close. Race-gated.
* The netevent per-process entry (`0xa38`, 4096 zone) is unlinked under the
  entry-list mutex and freed at `0x805587ae`; the process-exit walk clears a
  socket's cached pointer at `sock+0x3a8` (`0x8055837a`, `0x8055842a`) for every
  socket with `sock+0x498 == p_pid` that it can reach through six pcb lists.
  This *is* a deterministic dangling pointer if a socket outlives its creator
  and is not in those lists — see §4.4 — but WebContent cannot hand a socket to
  another process (`fork` blocked, `rdup` cap-gated), and the exit walk covers
  the normal cases.

### 3.7 Sony AIO (661–670) — ABA, not deterministic **[C]**

`aio_multi_delete` (`0x805b81f0`) does a shared lookup, drops the entry `sx`,
then re-acquires it exclusively and validates only the handle and a non-NULL
queue entry (`0x805b8760…0x805b8792`); it never compares the object identity.
The later build adds a token compare (`0x805b8bfc`/`0x805b8c26`). To exploit it
you must free and reallocate the same id slot 8 times while the deleter waits
for `sx_xlock` (3-bit generation + `sx` barging). Same-id double delete is a
no-op because the first delete NULLs `queue_ent[idx]`. This is a race/ABA
hypothesis, not a deterministic UAF. `aio_multi_wait` waiter nodes are on the
caller stack on 14.00 and the worker holds the reqhdr mutex for the whole walk
(`subagent_uaf_sony_tables.md` §2), so the 13.60 bagagwa shape is closed.

### 3.8 Other families checked and cleared

| Family | Verdict |
|---|---|
| `ktimer_*` (235–239) | id is bounds-checked (`< 0x20` at `0x808c900a`), delete sets the deleting bit and waits for `+0x9c == 0` before the destructor/`uma_zfree` (`0x808c90f7/0x808c915a`). Dedicated zone; no deterministic UAF. The unresolved clock-ops destructor (`0x83b55830`, BSS) is a *race* hypothesis only. |
| POSIX `shm_open`/`shm_unlink` (482/483) | hash table under a global sx (`0x80e757e0/0x80e76160`), object refcount at `+0x10`, unlink drops the name reference; standard, no stale node. |
| POSIX `ksem_*` (400–408) | DTYPE_SEM object, `+0x28` refcount, `+0x2c` destroyed flags; destroy only closes at refcount 0 else EBUSY (`0x80e6d350`); no stale pointer. |
| Standard POSIX AIO (314–317) | `cap_check(0x2ab)` at entry (`0x80da6810`, `0x80da6c00`, `0x80da6f90`); not WebContent-reachable, and the list walks are under `aioinfo+0x18`. |
| `physhm_*` (629/630) | path object + fd; no pager on 14.10 (first fault kills the process); open/unlink are list operations under a global mutex. No object UAF found; filesystem-policy bugs only. |
| `rdup` (603) | `cap_check(0x2ab)`; bound is `idx < fdt_nfiles`; install failure does `fdrop`. Not a UAF; capability-gated. |
| `free_stack` (620) | deterministic page free, no cred gate; closed as non-weaponisable (§4.3). |
| `imo_grow` / `im6o_grow` | real general-malloc array UAF but only on an `M_NOWAIT` allocation-failure path; no reachable forcing primitive. Failure-conditional, not deterministic. |

---

## 4. Ranked candidates

Ranking = (deterministic?) → (reachable without cred gate?) → (impact if
reachable). All three positives are deterministic; only the third is reachable,
and it is closed for weaponisation.

### 4.1 C1 — `budget_delete(id)` frees a budget a live kqueue still points at

**Class:** D1/D4/D6 (free with a persistent raw pointer, no race).

**Reachability:** `budget_delete` is syscall 569 (`0x239`), handler
`0xffffffff807afc10`. It has **no `libkernel_web` stub**; only a raw `syscall`
gadget can reach it. Gate: `0x807afc3d call 0xffffffff80810f20` tests
`cred+0x60` bit 62 (`0x80810f24 shr rax,0x3e`); failure returns `0x4e`
(ENOSYS). A second compare at `0x807afc4d` → `0x808110e0` against authid
`0x4800000000000010` selects a no-op success path. WebContent fails the bit-62
test, so this is **not** a WebContent primitive today.

**Producer side (kqueue reference).** `kqueueex` (141, stub RVA `0x1c5a0`,
handler `0x8051b4c0`) takes a budget reference only when
`proc+0x5d8 > 0xfffffff` and the appid is one of
`{0, 0x10000, 0x10200, 0x10300}` (`0x8051b740…0x8051b759`) and
`proc+0xb5 & 1 == 0` (`0x8051b75f`):

```
8051b768  mov  edi,[rax+0x5cc]       ; proc->p_budget_id
8051b76e  call 0xffffffff807af4a0    ; budget_ref: mtx_lock(+0x28); inc dword [+0x44]
8051b773  mov  [r14+0x120],rax       ; kq->budget = budget
```

`0x807af4ef inc dword [rbx+0x44]` is the extra reference.

**Free side.** `budget_delete(id)` ignores `+0x44`:

```
807afc74  mov  rdi,[global_budget_idt]
807afc84  call 0xffffffff805a29e0    ; exclusive id lookup (type 0x2000)
807afcaf  cmp  dword [r14+0x38],0    ; refcount (+0x38) only
807afcb4  jle  0xffffffff807afccf    ; free when <= 0
807afccf  call 0xffffffff807afe40    ; budget_free (arrays, +0x28 mtx)
807afce4  call 0xffffffff805a2570    ; id entry free
807afcf5  call 0xffffffff806d0730    ; mtx_destroy(obj+0x28)
807afd0b  call free(name)
807afd17  call free(array)
807afd22  call free(budget)          ; <-- object freed
```

`budget_delete(0)` (self) does check `+0x44` (`0x807afdba mov r13d,[+0x44]`,
`0x807afddd jne` → EBUSY), but `budget_delete(id)` never does. This is a plain
logic asymmetry: one path enforces the kqueue reference, the other does not.

**Use side.** `kqueue_close` (`0x8051d5c0`) at `0x8051d999`:

```
8051d999  mov  rdi,[rbx+0x120]       ; kq->budget (freed object)
8051d9a3  test rdi,rdi
8051d9a5  call 0xffffffff807af530    ; budget_unref
...
807af54c  call mtx_lock(budget+0x28) ; on freed memory
807af551  dec  dword [budget+0x44]   ; write into freed memory
807af555  call mtx_unlock(budget+0x28)
```

**Why deterministic.** Single thread: `budget_delete(id)` returns after the
free; `close(kqfd)` later reaches `0x8051d999` unconditionally. No other thread,
lock, timer, or allocation-failure is needed to create or reach the dangling
pointer. The only precondition is that the kqueue was created with a budget
reference (four system appids).

**Object / persistent pointer / reclaim.** Object is `malloc(0x48)` (zone 128).
Persistent pointer is `kq+0x120`, owned by a long-lived kqueue object. 128-byte
user-controlled allocations in the same zone exist (the 128-byte
`IP_MSFILTER`/`IPV6_MSFILTER` source list is a full `copyin` of user bytes), so
if the gate were bypassed the freed budget's `+0x28` mtx word and `+0x44` count
would be attacker-shaped.

**Verdict:** real deterministic UAF, **gated twice** (cred bit 62; kqueue budget
only for system appids). Not worth a WebContent exploit probe; useful as the
canonical proof that the class exists in Sony code.

### 4.2 C2 — `blockpool_unmap` frees container pages `[0,len)` for a mapping at offset `O != 0`

**Class:** deterministic wrong-object/ wrong-page free (a physical-page UAF
under a live PTE); not a double free.

**Reachability.** 655 (`0x28f`), stub RVA `0x1d2b0`, handler
`0xffffffff80bb7fa0`. No credential check inside the handler. The type gate
requires `entry->object->type == 0x0b` (`0x80bb804e cmp byte [rsi+0x9d],0xb`);
`blockpool_open` (653) does not create such an object, only `mmap_dmem` (628)
does, and it rejects nonsecure WebCore at `0x80811260` (denial string
`0x815ace67`). From WebContent, unmap returns EINVAL at the type check.

**Index math (the defect).**

```
80bb8073  shr  r15,0x10                ; len      -> page count
80bb807e  mov  rdx,[rax+0x20]          ; entry->start
80bb8082  sub  r14,rdx                 ; addr - entry->start
80bb8085  shr  r14,0x10                ; start page (64 KiB)
80bb8089  add  r15d,r14d               ; end page
80bb808c  mov  ecx,r14d
80bb808f  mov  r8d,r15d
80bb8092  call 0xffffffff80bb6400      ; unmap core
```

`entry->offset` (`entry+0x58`) is never read. The correct object page is
`(entry->offset >> 16) + ((addr - entry->start) >> 16)`; the code uses only the
second term. For a mapping made at container offset `O != 0` (the `mmap_dmem`
path accepts a user offset), `unmap(addr,len)` therefore frees container pages
`[0, len/64K)` instead of `[O/64K, O/64K + len/64K)`.

**Free side.** Core `0x80bb6400` → page-list builder `0x80bb6710` → PTE
removal/physical free `0x80afdc50`:

```
80bb658c  call 0xffffffff80bb6710     ; build list from page_array[start..end)
  80bb681b  call 0xffffffff80afd100   ; pmap_remove(pmap, addr, addr+len)
80bb65a0  call 0xffffffff80afdc50     ; free the listed pages
```

The PTE removal covers the requested VA range only; the page numbers freed come
from the wrong array indices. The container's pages 0..len are freed while they
remain mapped at the *other* VA that legitimately uses offset 0..O. That is a
deterministic physical-page UAF with a live, writable PTE (the same shape as the
`free_stack` page bug, but reached through the block-pool allocator instead of
`vm_object_page_remove`).

**Why deterministic.** One syscall, one thread; the address/offset are
attacker-chosen; no race and no allocation-failure path. Repeated unmap is
idempotent (state bits at `0x80bb67ac` and slot zeroing at `0x80bb67c2`), so the
defect is the offset omission, not a double free.

**Object / persistent pointer / reclaim.** Object: physical pages owned by the
DMEM container. Persistent pointer: the page-array entry and the other VA's
PTE. Reclaim: a freed physical page can be handed to another owner while the
stale PTE still maps it (page-table/UAF style), but this is inside the DMEM
container, not a general WebContent mapping.

**Residual [H]:** `blockpool_move` (673, `0x80bb9400` → core `0x80bb9580`)
manipulates the same page array and the descriptor slots at `obj+0x168/0x174/
0x180`; whether it can duplicate a page number into two slots (creating a
deterministic double free via a later unmap) was not proven. It is DMEM-gated
as well.

**Verdict:** deterministic and serious *for a DMEM process*; **not WebContent**
without an authid bypass.

### 4.3 C3 — `free_stack` frees an anonymous object's pages selected by user `rsp`

**Class:** deterministic page UAF / type confusion; the only deterministic
lifetime defect in the reachable set with **no credential check**.

**Reachability.** 620 (`0x26c`), narg 0, handler `0xffffffff80ce2980`, stub RVA
`0x1b5b0`. The handler takes no arguments and always returns 0. It computes

```
80ce299f  mov  rax,[rdi+8]            ; td_proc
80ce29a3  mov  rcx,[rdi+0x460]        ; td_frame
80ce29aa  mov  r14,[rcx+0x100]        ; frame->tf_rsp  (user rsp at syscall)
80ce29b1  mov  rbx,[rax+0x200]        ; vmspace
80ce29b8  add  r14,-0x80
80ce29bf  and  r14,~0x3fff            ; A = (rsp-0x80) & ~0x3fff
80ce29c6  call 0xffffffff804ce5a0     ; vm_map_lock
80ce29d5  call 0xffffffff804ce9b0     ; vm_map_lookup_entry(vm, A, &entry)
80ce29e2  sub  r14,[entry+0x20]       ; A - entry->start
80ce29e6  shr  r14,0xe
80ce29fe  mov  ecx,5
80ce2a0a  call 0xffffffff8066bfe0     ; page-remove on entry->object
```

`tf_rsp` is the user's `rsp` at the `syscall` instruction (`0x8045f9c1`,
`0x8045fbab`), so the object examined is fully user-selected.

**Gate and why it is "only" a page UAF.** `0x8066bfe0` is the object-side helper
used by `vm_map_madvise`; its guard at `0x8066c08c` is
`type <= OBJT_SWAP(1) && OBJ_ONEMAPPING(0x2000)`. Vnode mappings (type 2) are
skipped. For an anon/swap single-mapped object it removes and frees the pages
while the caller's PTE survives (`vm_page_free_toq` in this image does not
`pmap_remove_all`; the KASSERT is compiled out) — a deterministic writable
dangling PTE to a freed page.

**Why it is closed.** `free_stack_analysis.md` (correction block) and
`hardware_results.md` record probe132/133: the gate did not fire in the tested
anon shape, and even when it does, freed anon pages are inserted at the **tail**
of the DEFAULT-pool FIFO free list while PTE pages allocate from DIRECT, so a
fresh PTE allocation does not reuse them. The earlier probe75 panic confirms the
mechanism is live as a DoS. Verdict: deterministic page UAF, **non-weaponisable**
with the reachable allocator sinks. Do not re-run (AGENT §6).

**Object / persistent pointer / reclaim.** Object: physical pages of the anon
object. Persistent pointer: the user PTE + pmap pv entry. Reclaim: another
physical page allocation; blocked by pool/FIFO discipline on a memory-rich
console.

### 4.4 C4 — netevent socket cache `sock+0x3a8` can outlive its process entry

**Class:** D4/D6 (raw pointer in a long-lived object). Deterministic *if* the
socket survives the creator process.

**Free/clear sites.** Process exit `0x80558200`: the entry is unlinked under the
entry-list mutex and freed at `0x805587ae`. Before that, for each socket in six
pcb lists with `sock+0x498 == p_pid`, it takes `sock+0x238` and `sock+0xf0` and
writes `[sock+0x3a8] = 0` (`0x8055837a`, `0x8055842a`). A socket that is *not*
in those lists keeps a pointer into the freed `0xa38` entry (4096 zone).

**Why deterministic.** No race: if such a socket exists at process exit, the
free happens and the pointer survives by construction. Later netevent reads
(`0x8055a661`, `0x8055afa9`, `0x80559737`) dereference it.

**Why it is not a WebContent candidate.** Transferring a socket out of the
process needs `fork` (blocked), a working `rdup` (`cap_check 0x2ab`), or an
SCM_RIGHTS peer process (none in the WebContent sandbox). WebContent's own
sockets are in the pcb lists at its own exit. The Oct build does not change
this walk. Recorded as the highest-value *if* the process model ever changes.

### 4.5 C5 — `namedobj` type field / uninitialised `+0x10` (not a UAF)

`namedobj_create` is reachable (handle `0x9f` on 14.00) and the type is
attacker-controlled, but the record has no consumer on 14.00 (`mdbg_service`
gated) and delete removes the entry before the free. It is a latent type
confusion, not a deterministic UAF. Listed only because it is the one confirmed
reachable Sony handle family.

---

## 5. Ranking and probe recommendation

### 5.1 Ranked verdict

| Rank | Candidate | Deterministic? | Reachable from WebContent? | Impact | Worth a boot? |
|---:|---|---|---|---|---|
| 1 | `budget_delete(id)` vs `kq+0x120` (§4.1) | **Yes** (single-thread, no timing) | **No** — cred bit 62 required (authid compare selects a no-op path); kqueue budget only for system appids | UAF write (`dec`) + mtx on freed 0x48 object; controlled reclaim in zone 128 | No (gate confirmation only) |
| 2 | `blockpool_unmap` offset omission (§4.2) | **Yes** | **No** — needs type-0x0b entry; `mmap_dmem` authid | wrong physical-page free with live PTE | No (gate confirmation only) |
| 3 | `free_stack` (§4.3) | **Yes** | **Yes** (no cred check) | anon-page UAF; **closed** by allocator discipline (probe132/133) | No (do not rerun) |
| 4 | netevent `sock+0x3a8` (§4.4) | Yes *if* socket outlives process | **No** — no fd transfer in sandbox | raw pointer into freed 4096-zone entry | No |
| 5 | `namedobj` type/record (§4.5) | Type confusion, no free | Yes (create) | none without `mdbg_service` | No |

**Not deterministic (drop if the goal is determinism):** netcontrol `so_peer`
readers (`0x80715c94`/`0x80715d3c`, `0x80b2d7d1`/`0x80b2d82f`), netcontrol
notify slot (`0x80cf3b40`/`0x80cf3bce`), `EVFILT -15` hook (`0x8051f8c0` detach
vs taskqueue worker), AIO Prolapse (`0x805b81f0` identity gap), `kqueueex`
fd/`falloc` ordering, `imo_grow` (allocation-failure).

### 5.2 The answer to the lead's question

* Yes, the class is well-defined (D1–D7 above), and it is the *right* class to
  prefer over the race lanes the tree has been mining.
* In the 14.00 WebContent surface, **no ungated deterministic object UAF was
  found**. The Sony handle families are built correctly: the id table has a
  shared/exclusive per-entry lock, a live-state check, a generation bump on
  free, and the refcounted families drain waiters and test the refcount before
  the free. The one ungated deterministic lifetime bug (`free_stack`) is a page
  UAF that the hardware probes closed.
* The deterministic UAFs that do exist are exactly where a *credential boundary*
  also exists (`budget_delete`, `blockpool`/DMEM). That is not a coincidence:
  those paths are less exercised and their ownership rules are hand-rolled.

### 5.3 If a boot is spent anyway

Do **not** attempt C1–C4. Spend at most one boot on gate/reachability
confirmation, because none of these has been probed on 14.00:

1. `blockpool_open(0)` (653, stub `0x1ba70`): expect `fd >= 0` or `EMFILE`.
   Then `blockpool_unmap(a, 0x10000, 0)` on a plain anon mapping: expect `-1`
   / EINVAL (type gate). Then `mmap_dmem(NULL, 0x10000, -1, 0, 0, 0)` (628):
   expect `-1` / EPERM(1) and the nonsecure-WebCore message. Any `0` here is the
   only result that would justify a second boot.
2. Raw `syscall 569` with `{0, 0}` (no stub) and `570`/`571`: expect `-1` /
   ENOSYS(78) or EPERM. This confirms the budget gate and that no libkernel
   wrapper hides a bypass.
3. Optional: `evf_create`/`open`/`delete`/`close` (538–541, stubs
   `0x1c540/0x1c900/0x1b990/0x1c4c0`) ABI sanity. The code is sound; this only
   closes the "unprobed family" question. Use a 3-arg create and a valid name,
   and never mix delete/close on the wrong handle kind.

Expected outcome: all gates hold; the deterministic UAF lane is closed for
WebContent, and the tree should record that rather than spend boots on races.

---

## 6. What would change the verdict

1. **A credential/authid bypass** (or a system-appid execution context) turns
   C1 and C2 into immediate deterministic primitives. C1 is the cleaner of the
   two: the object is general malloc, the use is a lock + decrement, and the
   reclaim zone (128) is user-controlled.
2. **A WebContent-legal way to move a socket fd to another process** (a working
   `rdup` capability, an SCM_RIGHTS peer, or a persistent `socketex` name)
   revives C4, whose object is a 4096-zone general malloc with 16 fully
   attacker-controlled 0xa0 slots.
3. **Any future consumer of `namedobj` records** (a debug/daemon path that
   casts the 0x18-byte record) would make its type field dangerous, but the
   free path itself is sound.
4. **A new evf/osem API that opens by handle** would activate the unnamed-delete
   asymmetry in §3.1 and produce a one-call deterministic UAF. That is the
   single most important invariant to re-check after a firmware update.
5. **An allocator change** (or a controllable DEFAULT-pool sink) would reopen
   `free_stack`; the lifetime bug is still there.

---

## 7. Sources and evidence index

### Local documents
- `research/audit_sony_objects.md` — id table, name registry, evf/osem/blockpool background.
- `research/unaudited_surface.md` — stub RVAs, reachability labels.
- `research/subagent_uaf_scan.md` — 4,437-function same-function free/use scan.
- `research/subagent_uaf_field_frees.md` — cross-function stale-field pass; socket fields.
- `research/subagent_uaf_sony_tables.md` — per-family table; evf/osem safe proof.
- `research/subagent_aio_sony.md` — AIO/kqueueex; budget-vs-kqueue mismatch.
- `research/subagent_kqueue_scm.md` — kqueue/kevent, SCM_RIGHTS, EVFILT -15.
- `research/subagent_uaf_network.md` — EVFILT -15 detail, imo_grow, near-misses.
- `research/subagent_protoref_async_free.md` — TCP `SS_PROTOREF` async free.
- `research/blockpool_analysis.md` — blockpool object model, offset bug, gates.
- `research/free_stack_analysis.md` — corrected gate, probe132/133 closure.
- `research/subagent_imo_grow_design.md` — failure-conditional UAF.
- `research/hardware_results.md`, `AGENT.md` — probe results and dead-end list.

### Address index (14.00 VAs)

| Item | Address |
|---|---|
| id lookup shared / exclusive | `0x805a2620` / `0x805a29e0` |
| id entry free (`state=1`, `gen++`, `object=0`) | `0x805a2570` (`0x805a25a0`, `0x805a25c2`, `0x805a25c9`, `0x805a25d2`) |
| id flag test (`entry+0x22 & 1`) | `0x805a2560` |
| name registry insert / lookup / remove | `0x80ba2af0` / `0x80ba3000` / `0x80ba2c90` |
| `evf_create` / `delete` / `open` / `close` | `0x80dd80a0` / `0x80dd8310` / `0x80dd8920` / `0x80dd8a80` |
| evf object/name malloc | `0x80dd81a2` / `0x80dd8145` |
| evf named bit + refcount init | `0x80dd8207`, `0x80dd8214` (0), `0x80dd8253` (1) |
| evf delete free | `0x80dd840a` (name), `0x80dd8415` (object) |
| evf close free | `0x80dd8b24` (name), `0x80dd8b2f` (object) |
| evf drain | `0x80dd7e70` (`0x80dd7e90` dead, `0x80dd7ebb` waiters) |
| evf waiter last object access | `0x80dd78f7…0x80dd7928` |
| `osem_delete` / drain | `0x80e3eb80` / `0x80e3e6e0` |
| `namedobj_create` / `delete` | `0x80cec8b0` / `0x80ceca30` |
| `blockpool_open` / map / unmap / move | `0x80bb5eb0` / `0x80bb7700` / `0x80bb7fa0` / `0x80bb9400` |
| blockpool unmap index math | `0x80bb8073`, `0x80bb8082`, `0x80bb8085` |
| blockpool unmap core / PTE removal / page free | `0x80bb6400` → `0x80bb6710` (`0x80bb681b` → `0x80afd100`) → `0x80bb65a0` (`0x80afdc50`) |
| blockpool page-state check / zero | `0x80bb67ac…0x80bb67bd`, `0x80bb67c2` |
| `free_stack` | `0x80ce2980`; `0x80ce29fe` → `0x8066bfe0`; gate `0x8066c08c` |
| `kqueueex` / kqueue / kevent | `0x8051b4c0` / `0x8051b230` / `0x8051b830` |
| kqueue budget ref / store | `0x8051b76e`, `0x8051b773`; `0x807af4ef` |
| kqueue close budget use | `0x8051d999`, `0x8051d9a5`; `0x807af54c`, `0x807af551` |
| `budget_delete` / gate / free | `0x807afc10`; `0x80810f20`, `0x808110e0`; `0x807afccf…0x807afd22` |
| `budget_unref` | `0x807af530` |
| netevent exit unlink/free / cache clear | `0x80558200` (`0x805587ae`); `0x8055837a`, `0x8055842a` |
| netcontrol peer link | `0x80738860` (`0x80738999`, `0x807389aa`, `0x80738a2f/46`) |
| `sodealloc` peer clear / zone free | `0x807107c0` (`0x807108ea`, `0x807108fc`), `0x8071017c` |
| `so_peer` readers | `0x80715c94`/`0x80715d3c`, `0x80b2d7d1`/`0x80b2d82f`, `0x80738aa1` |
| AIO delete identity gap | `0x805b81f0`; Oct token `0x805b8bfc`/`0x805b8c26` |
| `thr_set_ucontext` stub / get / suspend | `0x80641d70` / `0x80641b20` / `0x80641810` |
| cred bit-62 / authid helpers | `0x80810f20` / `0x808110e0` |
| mmap_dmem WebCore denial | `0x80811260`; string `0x815ace67` |

### Caveats

- This is a static audit of one unverified dump. "Not present" is proven only
  for the paths read; a different Sony patch level could change any of it.
- The absence of a candidate in a family is a statement about the code shape,
  not about reachability. `evf_*`, `osem_*`, `blockpool_*`, `kqueueex`,
  `thr_*_ucontext` and `budget_*` are still **unprobed** on 14.00 hardware.
- Reclaim claims for `budget` (zone 128) and evf/osem (zone 128) assume the
  FreeBSD 11.4 malloc size classes as established in
  `hardware_results.md` ("malloc(0x68) → 112 → zone 128").
